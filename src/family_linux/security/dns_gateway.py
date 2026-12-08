"""Per-child DNS filtering gateway for Family Linux.

One resolver listens on loopback for each child account. nftables redirects a child's DNS
traffic (matched by Linux UID) to that child's listener, so each child gets their own rules.

For each query the resolver decides one of three things:
- block: the name matches a parent block rule. Answer 0.0.0.0 (AAAA gets an empty answer).
- allow: the name matches a parent allow rule. Forward to an unfiltered upstream.
- default: forward to the family-safe upstream chosen in the policy.

Blocked lookups and names the family upstream refuses are recorded as requests, so a parent
can review them and approve or dismiss them.

Stdlib only, so it runs on a stock Debian install with no extra packages.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple, Union

from family_linux.config import file_lock

BLOCK_IPV4 = b"\x00\x00\x00\x00"
DNS_PORT = 53
UDP_LIMIT = 4096
TCP_TIMEOUT = 5.0
UDP_TIMEOUT = 3.0

# What a blocking resolver answers with; never added to a child's allow list.
UNSPECIFIED_ADDRESSES = frozenset({"0.0.0.0", "::"})
BLOCK_SINKHOLE_ADDRESSES = frozenset({"0.0.0.0", "::", "127.0.0.1", "::1"})


def is_public_address(address: str) -> bool:
    """True only for globally routable unicast addresses.

    Rejects 0.0.0.0, ::, loopback (127.0.0.0/8, ::1), link-local (169.254.0.0/16, fe80::/10),
    private LAN (RFC1918, ULA, CGNAT), multicast, and reserved ranges so DNS rebinding cannot
    let the root-owned proxy reach localhost or home-network devices (routers, NAS, printers).
    """
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast

RCODE_FORMERR = 1
RCODE_SERVFAIL = 2
RCODE_NXDOMAIN = 3


def normalise(name: str) -> str:
    return name.strip().rstrip(".").lower()


class DomainRules:
    """Parent rules for one child.

    "example.com" matches example.com and its subdomains.
    "*.example" matches any host under example (the TLD-style wildcard used by the defaults).
    Allow rules take precedence over block rules.
    """

    def __init__(self, blocked: List[str], allowed: List[str]):
        self.blocked = [normalise(d) for d in blocked if d and d.strip()]
        self.allowed = [normalise(d) for d in allowed if d and d.strip()]

    @staticmethod
    def _matches(name: str, rule: str) -> bool:
        if rule.startswith("*."):
            return name.endswith("." + rule[2:])
        return name == rule or name.endswith("." + rule)

    def decide(self, name: str) -> str:
        """Returns "allow", "block", or "default"."""
        if any(self._matches(name, r) for r in self.allowed):
            return "allow"
        if any(self._matches(name, r) for r in self.blocked):
            return "block"
        return "default"


def parse_question(packet: bytes) -> Tuple[str, int, int]:
    """Returns (qname, qtype, end offset) for the first question. Raises ValueError if malformed."""
    if len(packet) < 17:
        raise ValueError("packet too short")
    qdcount = struct.unpack("!H", packet[4:6])[0]
    if qdcount < 1:
        raise ValueError("no question")

    pos = 12
    labels: List[str] = []
    while True:
        if pos >= len(packet):
            raise ValueError("truncated name")
        length = packet[pos]
        if length == 0:
            pos += 1
            break
        if length & 0xC0:
            raise ValueError("compressed names are not expected in questions")
        if pos + 1 + length > len(packet):
            raise ValueError("truncated label")
        labels.append(packet[pos + 1:pos + 1 + length].decode("ascii", "replace"))
        pos += 1 + length

    if pos + 4 > len(packet):
        raise ValueError("truncated question")
    qtype = struct.unpack("!H", packet[pos:pos + 2])[0]
    return normalise(".".join(labels)), qtype, pos + 4


def _response_header(query: bytes, rcode: int, ancount: int) -> bytes:
    request_flags = struct.unpack("!H", query[2:4])[0]
    recursion_desired = request_flags & 0x0100
    flags = 0x8000 | recursion_desired | 0x0080 | rcode  # QR, RD copied, RA
    return query[:2] + struct.pack("!HHHHH", flags, 1, ancount, 0, 0)


def block_response(query: bytes) -> bytes:
    """Answers a blocked query. A records get 0.0.0.0; other types get an empty answer."""
    _, qtype, end = parse_question(query)
    question = query[12:end]
    if qtype == 1:  # A
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + BLOCK_IPV4
        return _response_header(query, 0, 1) + question + answer
    return _response_header(query, 0, 0) + question


def error_response(query: bytes, rcode: int) -> bytes:
    """Returns a header-only reply with the given rcode, echoing the question when it parses."""
    try:
        _, _, end = parse_question(query)
        question = query[12:end]
    except ValueError:
        question = b""
    if len(query) < 4:
        # Too short to echo the question; reply with the transaction ID only.
        return query[:2].ljust(2, b"\x00") + struct.pack("!HHHHH", 0x8000 | rcode, 0, 0, 0, 0)
    return _response_header(query, rcode, 0) + question


# SafeSearch by DNS: the search engines' own addresses for their filtered service. Answered for the
# usual name, so the browser shows the normal address bar and only filtered results come back. It
# works in every browser and with every DNS provider (Firefox and Falkon have no SafeSearch policy).
SAFE_SEARCH_TARGETS = {
    "bing.com": "strict.bing.com",
    "www.bing.com": "strict.bing.com",
    "duckduckgo.com": "safe.duckduckgo.com",
    "www.duckduckgo.com": "safe.duckduckgo.com",
    "html.duckduckgo.com": "safe.duckduckgo.com",
    "lite.duckduckgo.com": "safe.duckduckgo.com",
    "start.duckduckgo.com": "safe.duckduckgo.com",
    "www.youtube.com": "restrict.youtube.com",
    "m.youtube.com": "restrict.youtube.com",
    "music.youtube.com": "restrict.youtube.com",
    "youtubei.googleapis.com": "restrict.youtube.com",
    "youtube.googleapis.com": "restrict.youtube.com",
    "www.youtube-nocookie.com": "restrict.youtube.com",
}
GOOGLE_SEARCH = re.compile(r"^(?:www\.|images\.|encrypted\.)?google\.(com|[a-z]{2}|co\.[a-z]{2}|com\.[a-z]{2})$")
QTYPE_A = 1
QTYPE_AAAA = 28


def safe_search_target(name: str) -> Optional[str]:
    """The filtered service to answer with for a search engine's name, or None."""
    name = normalise(name)
    if GOOGLE_SEARCH.match(name):
        return "forcesafesearch.google.com"
    return SAFE_SEARCH_TARGETS.get(name)


def build_query(name: str, qtype: int, txid: int = 0) -> bytes:
    labels = b"".join(bytes([len(part)]) + part.encode("ascii") for part in normalise(name).split("."))
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + labels + b"\x00" + struct.pack("!HH", qtype, 1)


def address_response(query: bytes, addresses: List[Tuple[str, int]]) -> bytes:
    """An answer to the query (A or AAAA) with the given addresses, under the name asked for."""
    _, qtype, end = parse_question(query)
    question = query[12:end]
    records = b""
    count = 0
    for address, ttl in addresses:
        if qtype == QTYPE_A and ":" not in address:
            rdata = socket.inet_pton(socket.AF_INET, address)
        elif qtype == QTYPE_AAAA and ":" in address:
            rdata = socket.inet_pton(socket.AF_INET6, address)
        else:
            continue
        records += b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, int(ttl), len(rdata)) + rdata
        count += 1
    return _response_header(query, 0, count) + question + records


def _udp_forward(query: bytes, upstream: str) -> Optional[bytes]:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(UDP_TIMEOUT)
        try:
            sock.sendto(query, (upstream, DNS_PORT))
            reply, _ = sock.recvfrom(UDP_LIMIT)
            return reply
        except OSError:
            return None


def _tcp_forward(query: bytes, upstream: str) -> Optional[bytes]:
    try:
        with socket.create_connection((upstream, DNS_PORT), timeout=TCP_TIMEOUT) as sock:
            sock.sendall(struct.pack("!H", len(query)) + query)
            size = struct.unpack("!H", _recv_exact(sock, 2))[0]
            return _recv_exact(sock, size)
    except OSError:
        return None


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise OSError("connection closed")
        data += chunk
    return data


Forwarder = Callable[[bytes, str, bool], Optional[bytes]]


def forward_dns(query: bytes, upstream: str, tcp: bool) -> Optional[bytes]:
    return _tcp_forward(query, upstream) if tcp else _udp_forward(query, upstream)


def _as_list(value: Union[str, Sequence[str]]) -> List[str]:
    return [value] if isinstance(value, str) else [v for v in value if v]


class RequestLog:
    """Blocked and unresolved lookups per child, kept in memory and flushed to a JSON file."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self._lock = threading.Lock()
        self._pending: Dict[str, Dict[str, Dict[str, object]]] = {}

    def record(self, child: str, name: str, reason: str) -> None:
        with self._lock:
            entry = self._pending.setdefault(child, {}).setdefault(
                name, {"count": 0, "reason": reason, "last_seen": ""}
            )
            entry["count"] = int(entry["count"]) + 1
            entry["last_seen"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            entry["reason"] = reason

    def flush(self) -> None:
        with self._lock:
            if not self._pending:
                return
            pending = self._pending
            self._pending = {}
        with file_lock(self.path):
            merged = load_requests(self.path)
            for child, names in pending.items():
                bucket = merged.setdefault(child, {})
                for name, entry in names.items():
                    existing = bucket.setdefault(name, {"count": 0, "reason": entry["reason"], "last_seen": ""})
                    existing["count"] = int(existing["count"]) + int(entry["count"])
                    existing["last_seen"] = entry["last_seen"]
                    existing["reason"] = entry["reason"]
                # Bounded: only the most recent requests per child are kept.
                if len(bucket) > MAX_REQUESTS_PER_CHILD:
                    newest = sorted(bucket.items(), key=lambda item: str(item[1].get("last_seen", "")), reverse=True)
                    merged[child] = dict(newest[:MAX_REQUESTS_PER_CHILD])
            _write_private(self.path, merged)


MAX_REQUESTS_PER_CHILD = 200


def _write_private(path: Path, data: dict) -> None:
    """Writes the request file readable by root only: it lists every child's blocked sites."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(data, indent=2))
    os.chmod(tmp, 0o600)  # an older file left at the temporary name keeps its mode otherwise
    os.replace(tmp, path)


def load_requests(path: Path) -> Dict[str, Dict[str, Dict[str, object]]]:
    """Returns {child: {domain: {count, reason, last_seen}}} from the request file."""
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def clear_request(path: Path, child: str, name: str) -> None:
    target = Path(path)
    with file_lock(target):
        requests = load_requests(target)
        if name in requests.get(child, {}):
            del requests[child][name]
            _write_private(target, requests)


def _skip_name(packet: bytes, pos: int) -> int:
    """Returns the offset just past a (possibly compressed) name starting at pos."""
    while True:
        length = packet[pos]
        if length == 0:
            return pos + 1
        if length & 0xC0:
            return pos + 2
        pos += 1 + length


def _svcb_address_hints(rdata: bytes) -> List[str]:
    """Addresses from the ipv4hint and ipv6hint parameters of an HTTPS or SVCB record (RFC 9460).

    Browsers connect to these addresses directly, so they must be learned like A and AAAA answers.
    The target name is never compressed in SVCB, so it is skipped as plain labels.
    """
    found: List[str] = []
    pos = 2  # SvcPriority
    while rdata[pos] != 0:  # TargetName, uncompressed labels
        pos += 1 + rdata[pos]
    pos += 1
    while pos + 4 <= len(rdata):
        key, length = struct.unpack("!HH", rdata[pos:pos + 4])
        pos += 4
        value = rdata[pos:pos + length]
        pos += length
        if key == 4 and len(value) % 4 == 0:  # ipv4hint
            found += [socket.inet_ntop(socket.AF_INET, value[i:i + 4]) for i in range(0, len(value), 4)]
        elif key == 6 and len(value) % 16 == 0:  # ipv6hint
            found += [socket.inet_ntop(socket.AF_INET6, value[i:i + 16]) for i in range(0, len(value), 16)]
    return found


def _svcb_ech_config_ids(rdata: bytes) -> List[int]:
    """Config IDs of the ech parameter (key 5) in an HTTPS or SVCB record."""
    ids: List[int] = []
    pos = 2
    while rdata[pos] != 0:
        pos += 1 + rdata[pos]
    pos += 1
    while pos + 4 <= len(rdata):
        key, length = struct.unpack("!HH", rdata[pos:pos + 4])
        pos += 4
        value = rdata[pos:pos + length]
        pos += length
        if key == 5:  # ech: ECHConfigList; each config starts with version(2), length(2), config_id(1)
            cursor = 2
            end = min(2 + struct.unpack("!H", value[:2])[0], len(value))
            while cursor + 5 <= end:
                config_length = struct.unpack("!H", value[cursor + 2:cursor + 4])[0]
                ids.append(value[cursor + 4])
                cursor += 4 + config_length
    return ids


def _answers(reply: bytes):
    """Yields (rtype, ttl, rdata) for each answer in a successful reply. Malformed input stops early."""
    if len(reply) < 12 or (reply[3] & 0x0F) != 0:
        return
    qdcount, ancount = struct.unpack("!HH", reply[4:8])
    pos = 12
    for _ in range(qdcount):
        pos = _skip_name(reply, pos) + 4
    for _ in range(ancount):
        pos = _skip_name(reply, pos)
        rtype, _, ttl, rdlength = struct.unpack("!HHIH", reply[pos:pos + 10])
        pos += 10
        rdata = reply[pos:pos + rdlength]
        pos += rdlength
        yield rtype, ttl, rdata


def parse_answer_ech_config_ids(reply: bytes) -> List[Tuple[int, int]]:
    """(config_id, ttl) for each ECH config advertised in an HTTPS or SVCB answer."""
    found: List[Tuple[int, int]] = []
    try:
        for rtype, ttl, rdata in _answers(reply):
            if rtype in (64, 65) and len(rdata) >= 3:
                found.extend((config_id, ttl) for config_id in _svcb_ech_config_ids(rdata))
    except (IndexError, struct.error, ValueError):
        pass
    return found


def parse_answer_addresses(reply: bytes) -> List[Tuple[str, int]]:
    """Returns (address, ttl) for every A, AAAA, and HTTPS/SVCB address hint in a successful reply.

    Malformed replies yield whatever was read before the error, so a bad reply never
    stops the resolver.
    """
    found: List[Tuple[str, int]] = []
    try:
        for rtype, ttl, rdata in _answers(reply):
            if rtype == 1 and len(rdata) == 4:
                found.append((socket.inet_ntop(socket.AF_INET, rdata), ttl))
            elif rtype == 28 and len(rdata) == 16:
                found.append((socket.inet_ntop(socket.AF_INET6, rdata), ttl))
            elif rtype in (64, 65) and len(rdata) >= 3:
                found.extend((address, ttl) for address in _svcb_address_hints(rdata))
    except (IndexError, struct.error, OSError, ValueError):
        pass
    return found


NFT_TABLE_NAME = "family_linux"
MIN_ALLOW_SECONDS = 60
MAX_ALLOW_SECONDS = 3600
MAX_ADDRESSES_PER_ANSWER = 32


def allow_set_names(uid: int) -> Tuple[str, str]:
    """Names of the IPv4 and IPv6 address sets for one child's UID."""
    return f"allow4_{uid}", f"allow6_{uid}"


class AddressAllowList:
    """Keeps a child's nftables address sets in step with the addresses their lookups returned.

    Each address is allowed for the TTL of the record that returned it. The sets are
    defined by web_gateway.render_nft; this only adds and refreshes elements.
    """

    def __init__(self, uid: int, runner: Optional[Callable[[str], int]] = None):
        self.uid = uid
        self.v4, self.v6 = allow_set_names(uid)
        self._run = runner or _run_nft_script

    def add(self, entries: List[Tuple[str, int]]) -> int:
        """Allows each address, in one nft transaction. Returns how many were added.

        It used to run nft twice per address (delete, then add): slow for every lookup, and a
        connection made between the two was refused. Now one batch adds each address (a no-op if
        it is there), deletes it and adds it again with the new timeout. nft applies a batch as one
        transaction, so the address is never missing in between.
        """
        lines = []
        count = 0
        for address, ttl in entries[:MAX_ADDRESSES_PER_ANSWER]:
            family_set = self.v6 if ":" in address else self.v4
            seconds = min(max(int(ttl), MIN_ALLOW_SECONDS), MAX_ALLOW_SECONDS)
            element = f"add element inet {NFT_TABLE_NAME} {family_set} {{ {address} timeout {seconds}s }}"
            lines += [element, f"delete element inet {NFT_TABLE_NAME} {family_set} {{ {address} }}", element]
            count += 1
        if not lines:
            return 0
        return count if self._run("\n".join(lines) + "\n") == 0 else 0


def _run_nft_script(script: str) -> int:
    try:
        return subprocess.run(["nft", "-f", "-"], input=script, capture_output=True, text=True).returncode
    except OSError:
        return 127


class ChildResolver:
    """Answers one child's DNS queries according to that child's rules."""

    def __init__(
        self,
        username: str,
        rules: DomainRules,
        family_upstream: Union[str, Sequence[str]],
        general_upstream: Union[str, Sequence[str]],
        log: RequestLog,
        forward: Forwarder = forward_dns,
        allow_list: Optional[AddressAllowList] = None,
        learned_addresses=None,
        learned_names=None,
        learned_ech=None,
        learned_name_addresses=None,
        safe_search: bool = False,
    ):
        self.username = username
        self.rules = rules
        self.safe_search = safe_search
        self.family_upstreams = _as_list(family_upstream)
        self.general_upstreams = _as_list(general_upstream)
        self.log = log
        self.forward = forward
        self.allow_list = allow_list
        # Stores from tls_proxy (duck-typed: remember(key, seconds)). They let the HTTPS
        # proxy check that a connection's address and name came from an allowed lookup.
        self.learned_addresses = learned_addresses
        self.learned_names = learned_names
        self.learned_ech = learned_ech
        # Each name's addresses, so the proxy can try another when one cannot be reached.
        self.learned_name_addresses = learned_name_addresses

    def _forward_any(self, query: bytes, upstreams: List[str], tcp: bool) -> Optional[bytes]:
        """The first answer from the upstreams, in order. The second server of the provider is
        tried when the first does not answer (a lost UDP packet used to fail the lookup)."""
        for upstream in upstreams:
            reply = self.forward(query, upstream, tcp)
            if reply is not None:
                return reply
        return None

    def answer(self, query: bytes, tcp: bool = False) -> bytes:
        try:
            name, qtype, _ = parse_question(query)
        except ValueError:
            return error_response(query, RCODE_FORMERR)

        decision = self.rules.decide(name)
        if decision == "block":
            self.log.record(self.username, name, "blocked by parent rule")
            return block_response(query)

        upstreams = self.general_upstreams if decision == "allow" else self.family_upstreams
        target = safe_search_target(name) if self.safe_search else None
        if target is not None:
            # The search engine's filtered service, under the name asked for. Other record types
            # (HTTPS, for example, which can carry the unfiltered addresses) get an empty answer.
            reply = None
            if qtype in (QTYPE_A, QTYPE_AAAA):
                reply = self._forward_any(build_query(target, qtype, struct.unpack("!H", query[:2])[0]), upstreams, tcp)
                if reply is None:
                    return error_response(query, RCODE_SERVFAIL)
            reply = address_response(query, parse_answer_addresses(reply) if reply else [])
        else:
            reply = self._forward_any(query, upstreams, tcp)
        if reply is None:
            return error_response(query, RCODE_SERVFAIL)

        raw_addresses = parse_answer_addresses(reply)
        addresses = [(a, ttl) for a, ttl in raw_addresses if is_public_address(a)]
        if decision == "default" and len(reply) >= 4:
            if (reply[3] & 0x0F) == RCODE_NXDOMAIN:
                self.log.record(self.username, name, "not resolved by family filter")
            elif not addresses and any(a in BLOCK_SINKHOLE_ADDRESSES for a, _ in raw_addresses):
                # Some family services block by answering 0.0.0.0 or 127.0.0.1 rather than NXDOMAIN.
                self.log.record(self.username, name, "blocked by family filter")
        # Only public addresses from answers the parent allowed reach this point. Blocked answers,
        # 0.0.0.0, loopback, and private LAN addresses are never learned.
        if addresses:
            if self.allow_list is not None:
                self.allow_list.add(addresses)
            ttl = min(max(min(ttl for _, ttl in addresses), MIN_ALLOW_SECONDS), MAX_ALLOW_SECONDS)
            if self.learned_addresses is not None:
                for address, _ in addresses[:MAX_ADDRESSES_PER_ANSWER]:
                    self.learned_addresses.remember(address, ttl)
            if self.learned_names is not None:
                self.learned_names.remember(name, ttl)
            if self.learned_name_addresses is not None:
                for address, _ in addresses[:MAX_ADDRESSES_PER_ANSWER]:
                    self.learned_name_addresses.remember(name, address, ttl)
        if self.learned_ech is not None:
            for config_id, ech_ttl in parse_answer_ech_config_ids(reply):
                self.learned_ech.remember(str(config_id), max(min(ech_ttl, MAX_ALLOW_SECONDS), MIN_ALLOW_SECONDS))
        return reply


MAX_DNS_WORKERS = 64


def _serve_udp(host: str, port: int, resolver: ChildResolver, family: int = socket.AF_INET) -> None:
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    sock.bind((host, port))

    def handle(query: bytes, addr) -> None:
        try:
            sock.sendto(resolver.answer(query), addr)
        except OSError:
            pass

    with ThreadPoolExecutor(max_workers=MAX_DNS_WORKERS) as pool:
        while True:
            query, addr = sock.recvfrom(UDP_LIMIT)
            pool.submit(handle, query, addr)


def _serve_tcp(host: str, port: int, resolver: ChildResolver, family: int = socket.AF_INET) -> None:
    listener = socket.socket(family, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    listener.bind((host, port))
    listener.listen(16)

    def handle(conn: socket.socket) -> None:
        with conn:
            conn.settimeout(TCP_TIMEOUT)
            try:
                size = struct.unpack("!H", _recv_exact(conn, 2))[0]
                query = _recv_exact(conn, size)
                reply = resolver.answer(query, tcp=True)
                conn.sendall(struct.pack("!H", len(reply)) + reply)
            except OSError:
                return

    with ThreadPoolExecutor(max_workers=MAX_DNS_WORKERS) as pool:
        while True:
            conn, _ = listener.accept()
            pool.submit(handle, conn)


def _listen(target: Callable, address: str, port: int, args: tuple, family: int) -> None:
    """Runs one listener. An unavailable address (for example IPv6 disabled) is reported, not fatal."""
    try:
        target(address, port, *args, family=family)
    except OSError as exc:
        print(f"[Family Linux] listener {address}:{port} not started: {exc}", file=sys.stderr, flush=True)


def load_config(path: Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def reload_rules(config_path: Path, by_name: Dict[str, tuple]) -> int:
    """Applies the block and allow lists from the configuration file to the running resolvers.
    Children added or removed need a restart (their ports change); web_gateway.py does that."""
    try:
        config = load_config(config_path)
    except (OSError, ValueError) as exc:
        print(f"[Family Linux] reload failed, rules unchanged: {exc}", file=sys.stderr, flush=True)
        return 0
    updated = 0
    for child in config.get("children", []):
        entry = by_name.get(child.get("username"))
        if entry is None:
            continue
        rules = DomainRules(child.get("blocked", []), child.get("allowed", []))
        resolver, ctx = entry
        resolver.rules = rules
        resolver.safe_search = bool(child.get("safe_search", False))
        if ctx is not None:
            ctx.rules = rules
        updated += 1
    print(f"[Family Linux] rules reloaded for {updated} child account(s)", flush=True)
    return updated


def run(config: dict, config_path: Optional[Path] = None) -> None:
    """Starts DNS and HTTP(S) name-check listeners per child, plus the periodic request flush."""
    from family_linux.security import tls_proxy  # imported here: tls_proxy depends on this module

    log = RequestLog(Path(config["requests_path"]))
    host = config.get("listen_address", "127.0.0.1")
    threads = []
    by_name: Dict[str, tuple] = {}
    stores_to_prune = []
    for child in config["children"]:
        rules = DomainRules(child.get("blocked", []), child.get("allowed", []))
        learned_addresses = tls_proxy.LearnedAddresses()
        learned_names = tls_proxy.LearnedNames()
        learned_ech = tls_proxy.LearnedEchConfigs()
        name_addresses = tls_proxy.LearnedNameAddresses()
        stores_to_prune.extend((learned_addresses, learned_names, learned_ech, name_addresses))
        resolver = ChildResolver(
            username=child["username"],
            rules=rules,
            family_upstream=child.get("family_upstreams") or config.get("family_upstreams") or config["family_upstream"],
            general_upstream=config.get("general_upstreams") or config["general_upstream"],
            log=log,
            allow_list=AddressAllowList(child["uid"]) if child.get("uid") is not None else None,
            learned_addresses=learned_addresses,
            learned_names=learned_names,
            learned_ech=learned_ech,
            learned_name_addresses=name_addresses,
            safe_search=bool(child.get("safe_search", False)),
        )
        ctx = None
        if child.get("tls_port") is not None:
            ctx = tls_proxy.ProxyContext(
                username=child["username"],
                rules=rules,
                learned_addresses=learned_addresses,
                learned_names=learned_names,
                learned_ech=learned_ech,
                name_addresses=name_addresses,
                log=log,
            )
        by_name[child["username"]] = (resolver, ctx)
        # Redirected IPv6 traffic lands on ::1, so every service listens on both loopbacks.
        for family, address in ((socket.AF_INET, host), (socket.AF_INET6, "::1")):
            for target, port, args in (
                (_serve_udp, int(child["port"]), (resolver,)),
                (_serve_tcp, int(child["port"]), (resolver,)),
                *(((tls_proxy.serve, int(child["tls_port"]), (ctx,)),) if ctx is not None else ()),
            ):
                thread = threading.Thread(
                    target=_listen, args=(target, address, port, args, family), daemon=True
                )
                thread.start()
                threads.append(thread)

    reload_event = threading.Event()
    if config_path is not None:
        # Signal handler only sets an event; doing file I/O or print inside a signal handler can
        # raise RuntimeError (reentrant buffered I/O) or deadlock with the main loop.
        signal.signal(signal.SIGHUP, lambda *_: reload_event.set())
    print(f"[Family Linux] DNS gateway serving {len(config['children'])} child account(s)", flush=True)
    interval = float(config.get("flush_seconds", 30))
    next_flush = time.monotonic() + interval
    try:
        while True:
            wait_for = max(0.0, next_flush - time.monotonic())
            if reload_event.wait(timeout=wait_for):
                reload_event.clear()
                if config_path is not None:
                    reload_rules(config_path, by_name)
            if time.monotonic() >= next_flush:
                log.flush()
                for store in stores_to_prune:
                    store.prune()
                next_flush = time.monotonic() + interval
    except KeyboardInterrupt:
        log.flush()


def main(argv: Optional[List[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="Family Linux per-child DNS gateway")
    parser.add_argument("--config", type=Path, required=True, help="Gateway configuration JSON")
    args = parser.parse_args(argv)
    run(load_config(args.config), config_path=args.config)


if __name__ == "__main__":
    sys.exit(main())
