"""Server-name control for a child's HTTPS and HTTP connections.

Address allow sets stop a child reaching addresses no allowed lookup returned, but a CDN address
serves many sites. This module checks the name each connection asks for:

- HTTPS (port 443): the server name in the TLS ClientHello (SNI). It is sent in plain text, so
  it can be read without decrypting anything.
- HTTP (port 80): the Host header.

nftables redirects a child's port 80 and 443 traffic to a per-child proxy. The proxy reads the
first bytes, decides, and then either relays the connection to its original destination or
closes it. A connection is allowed when all of these hold:

- the destination address was returned by an allowed lookup of this child
- the name was looked up through this child's gateway (so it passed the family filter), or a
  parent allow rule names it
- the name is not blocked by a parent rule
- the ClientHello carries no encrypted server name (ECH), which would hide the real name

Linux only: the original destination comes from the kernel's connection tracking.
"""

from __future__ import annotations

import ipaddress
import socket
import struct
import sys
import threading
import time
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

from family_linux.security.dns_gateway import DomainRules, RequestLog, TCP_TIMEOUT, is_public_address

TLS_CONTENT_HANDSHAKE = 0x16
TLS_HANDSHAKE_CLIENT_HELLO = 0x01
EXT_SERVER_NAME = 0x0000
EXT_ENCRYPTED_CLIENT_HELLO = 0xFE0D
SO_ORIGINAL_DST = 80  # IPv4: SOL_IP level
IP6T_SO_ORIGINAL_DST = 80  # IPv6: IPPROTO_IPV6 level
HELLO_LIMIT = 16384
HELLO_TIMEOUT = 5.0
# Connect timeout while other addresses remain to try, and how many of them to try.
FALLBACK_CONNECT_TIMEOUT = 2.0
MAX_FALLBACK_ADDRESSES = 4
MAX_PROXY_CONNECTIONS = 256
STORE_PRUNE_THRESHOLD = 512


class _Store:
    """Timed membership: each key is remembered until its expiry."""

    def __init__(self, clock: Callable[[], float] = time.monotonic):
        self._clock = clock
        self._expiry: Dict[str, float] = {}
        self._lock = threading.Lock()

    def remember(self, key: str, seconds: float) -> None:
        now = self._clock()
        with self._lock:
            self._expiry[key] = now + seconds
            if len(self._expiry) > STORE_PRUNE_THRESHOLD:
                for k in [k for k, exp in self._expiry.items() if exp <= now]:
                    del self._expiry[k]

    def prune(self) -> int:
        now = self._clock()
        with self._lock:
            expired = [k for k, exp in self._expiry.items() if exp <= now]
            for k in expired:
                del self._expiry[k]
            return len(expired)

    def remembered(self, key: str) -> bool:
        with self._lock:
            expiry = self._expiry.get(key)
            if expiry is None:
                return False
            if expiry <= self._clock():
                del self._expiry[key]
                return False
            return True


class LearnedAddresses(_Store):
    """Addresses returned by this child's allowed lookups, for their TTL."""

    def remember(self, address: str, seconds: float) -> None:  # type: ignore[override]
        super().remember(str(ipaddress.ip_address(address)), seconds)

    def allowed(self, address: str) -> bool:
        return self.remembered(str(ipaddress.ip_address(address)))


class LearnedEchConfigs(_Store):
    """ECH config IDs advertised by allowed lookups. A hello that uses one of these is real ECH."""

    def remember(self, config_id: str, seconds: float) -> None:  # type: ignore[override]
        super().remember(config_id, seconds)

    def used(self, config_id: int) -> bool:
        return self.remembered(str(config_id))


class LearnedNames(_Store):
    """Names this child looked up through the gateway and was allowed to resolve."""

    def remember(self, name: str, seconds: float) -> None:  # type: ignore[override]
        super().remember(name.rstrip(".").lower(), seconds)

    def allowed(self, name: str) -> bool:
        return self.remembered(name.rstrip(".").lower())


class LearnedNameAddresses:
    """The addresses each allowed lookup returned, by name, so a failed connection can try another.

    Without this, a site whose IPv6 address cannot be reached fails for the child: the redirect
    has already accepted the browser's connection, so the browser sees a dropped connection
    instead of "unreachable" and never falls back to IPv4 as it would on its own.
    """

    def __init__(self, clock: Callable[[], float] = time.monotonic):
        self._clock = clock
        self._by_name: Dict[str, Dict[str, float]] = {}
        self._lock = threading.Lock()

    def remember(self, name: str, address: str, seconds: float) -> None:
        key = name.rstrip(".").lower()
        now = self._clock()
        with self._lock:
            self._by_name.setdefault(key, {})[str(ipaddress.ip_address(address))] = now + seconds
            if len(self._by_name) > STORE_PRUNE_THRESHOLD:
                self._prune_locked(now)

    def prune(self) -> int:
        now = self._clock()
        with self._lock:
            return self._prune_locked(now)

    def _prune_locked(self, now: float) -> int:
        removed = 0
        for key in list(self._by_name):
            entries = self._by_name[key]
            for address in [a for a, expiry in entries.items() if expiry <= now]:
                del entries[address]
                removed += 1
            if not entries:
                del self._by_name[key]
        return removed

    def addresses(self, name: str) -> List[str]:
        key = name.rstrip(".").lower()
        now = self._clock()
        with self._lock:
            entries = self._by_name.get(key, {})
            for address in [a for a, expiry in entries.items() if expiry <= now]:
                del entries[address]
            return list(entries)


def connection_candidates(
    address: str, name: Optional[str], ctx: "ProxyContext"
) -> List[str]:
    """The original destination first, then the name's other allowed addresses, other family first."""
    original = ipaddress.ip_address(address)
    candidates = [str(original)]
    if not name or ctx.name_addresses is None:
        return candidates
    others = [
        a for a in ctx.name_addresses.addresses(name)
        if a != str(original) and ctx.learned_addresses.allowed(a)
    ]
    others.sort(key=lambda a: ipaddress.ip_address(a).version == original.version)
    return candidates + others[:MAX_FALLBACK_ADDRESSES]


@dataclass
class ClientHelloInfo:
    sni: Optional[str]
    ech: bool
    # Config ID of an outer ECH extension (None when there is none). Real ECH uses a config
    # advertised in DNS; GREASE uses a random one, and its outer name is the real name.
    ech_config_id: Optional[int] = None


def parse_client_hello(data: bytes) -> Optional[ClientHelloInfo]:
    """Reads the server name from a TLS ClientHello (including one split across TLS records).

    Returns None while the hello is incomplete. Raises ValueError if the bytes are not a TLS
    ClientHello.
    """
    if len(data) < 5:
        return None
    # Reassemble consecutive TLS Handshake records: modern browsers with post-quantum hybrid
    # keyshares (e.g. X25519MLKEM768) can fragment a single ClientHello across multiple records.
    body = bytearray()
    offset = 0
    hello_length: Optional[int] = None
    while offset < len(data):
        if len(data) - offset < 5:
            return None
        if data[offset] != TLS_CONTENT_HANDSHAKE:
            raise ValueError("not a TLS handshake record")
        record_length = struct.unpack("!H", data[offset + 3:offset + 5])[0]
        if len(data) - offset < 5 + record_length:
            return None
        body.extend(data[offset + 5:offset + 5 + record_length])
        offset += 5 + record_length
        if hello_length is None and len(body) >= 4:
            if body[0] != TLS_HANDSHAKE_CLIENT_HELLO:
                raise ValueError("not a ClientHello")
            hello_length = int.from_bytes(body[1:4], "big")
        if hello_length is not None and len(body) >= 4 + hello_length:
            break
    if hello_length is None or len(body) < 4 + hello_length:
        return None
    hello = bytes(body[4:4 + hello_length])
    try:
        pos = 2 + 32  # client version and random
        pos += 1 + hello[pos]  # session id
        pos += 2 + struct.unpack("!H", hello[pos:pos + 2])[0]  # cipher suites
        pos += 1 + hello[pos]  # compression methods
        if pos + 2 > len(hello):
            return ClientHelloInfo(sni=None, ech=False)  # TLS hello without extensions
        extensions_length = struct.unpack("!H", hello[pos:pos + 2])[0]
        pos += 2
        end = min(pos + extensions_length, len(hello))
        sni: Optional[str] = None
        ech = False
        ech_config_id: Optional[int] = None
        while pos + 4 <= end:
            ext_type, ext_length = struct.unpack("!HH", hello[pos:pos + 4])
            pos += 4
            if pos + ext_length > len(hello):
                raise ValueError("truncated extension")  # never read a partial value
            ext_data = hello[pos:pos + ext_length]
            pos += ext_length
            if ext_type == EXT_SERVER_NAME and sni is None:
                sni = _parse_server_name(ext_data)
            elif ext_type == EXT_ENCRYPTED_CLIENT_HELLO:
                ech = True
                if len(ext_data) >= 6 and ext_data[0] == 0:  # outer: kdf(2), aead(2), config_id(1)
                    ech_config_id = ext_data[5]
        return ClientHelloInfo(sni=sni, ech=ech, ech_config_id=ech_config_id)
    except (IndexError, struct.error) as exc:
        raise ValueError("malformed ClientHello") from exc


def _parse_server_name(data: bytes) -> Optional[str]:
    if len(data) < 2:
        return None
    pos = 2
    list_end = min(2 + struct.unpack("!H", data[:2])[0], len(data))
    while pos + 3 <= list_end:
        name_type = data[pos]
        name_length = struct.unpack("!H", data[pos + 1:pos + 3])[0]
        if pos + 3 + name_length > len(data):
            raise ValueError("truncated server name")  # never return a partial name
        name = data[pos + 3:pos + 3 + name_length]
        if name_type == 0:
            return name.decode("ascii", "replace").rstrip(".").lower()
        pos += 3 + name_length
    return None


def parse_http_host(data: bytes) -> Optional[str]:
    """Returns the Host header (without port), "" if absent or ambiguous, or None while incomplete."""
    if b"\r\n\r\n" not in data:
        return None if len(data) < HELLO_LIMIT else ""
    head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1")
    hosts: List[str] = []
    for line in head.split("\r\n")[1:]:
        name, _, value = line.partition(":")
        if name.strip().lower() == "host":
            raw = value.strip()
            if raw.startswith("["):
                host = raw[1:].split("]", 1)[0]
            else:
                host = raw.split(":", 1)[0]
            hosts.append(host.rstrip(".").lower())
    if not hosts or len(set(hosts)) > 1:
        # Missing Host or multiple conflicting Host headers (request smuggling): refuse.
        return ""
    return hosts[0]


def force_http_connection_close(data: bytes) -> bytes:
    """Rewrites HTTP/1.x request headers to request Connection: close.

    On port 80 only the first request's Host header is inspected; closing after that request stops
    a client reusing the same TCP socket to send a second request with a blocked Host header.
    """
    sep = b"\r\n\r\n"
    if sep not in data:
        return data
    head_bytes, rest = data.split(sep, 1)
    lines = head_bytes.split(b"\r\n")
    kept = [lines[0]]
    for line in lines[1:]:
        header_name = line.partition(b":")[0].strip().lower()
        if header_name in (b"connection", b"proxy-connection"):
            continue
        kept.append(line)
    kept.append(b"Connection: close")
    return b"\r\n".join(kept) + sep + rest


def parse_original_dst_v4(raw: bytes) -> Tuple[str, int]:
    """Parses a sockaddr_in returned by SO_ORIGINAL_DST."""
    port = struct.unpack("!H", raw[2:4])[0]
    return socket.inet_ntoa(raw[4:8]), port


def parse_original_dst_v6(raw: bytes) -> Tuple[str, int]:
    """Parses a sockaddr_in6 returned by IP6T_SO_ORIGINAL_DST."""
    port = struct.unpack("!H", raw[2:4])[0]
    return socket.inet_ntop(socket.AF_INET6, raw[8:24]), port


def original_destination(sock: socket.socket) -> Tuple[str, int]:
    """The address a redirected connection was originally sent to (Linux netfilter)."""
    if sock.family == socket.AF_INET6:
        return parse_original_dst_v6(sock.getsockopt(socket.IPPROTO_IPV6, IP6T_SO_ORIGINAL_DST, 28))
    return parse_original_dst_v4(sock.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16))


def decide(
    rules: DomainRules,
    learned_addresses: LearnedAddresses,
    learned_names: LearnedNames,
    address: str,
    name: Optional[str],
    ech: bool,
    ech_config_id: Optional[int] = None,
    learned_ech: Optional["LearnedEchConfigs"] = None,
) -> Tuple[bool, str]:
    """Returns (allowed, reason) for one connection."""
    if not is_public_address(address):
        return False, f"non-public destination address {address} not permitted"
    if not learned_addresses.allowed(address):
        return False, f"address {address} not returned by an allowed lookup"
    if ech and learned_ech is not None and ech_config_id is not None and learned_ech.used(ech_config_id):
        # Real ECH with a config from an allowed lookup: the real name is hidden, so refuse.
        return False, "encrypted server name not permitted"
    if not name:
        return False, "no server name"
    verdict = rules.decide(name)
    if verdict == "block":
        return False, "blocked by parent rule"
    if verdict == "allow":
        return True, "allowed by parent rule"
    if learned_names.allowed(name):
        return True, "looked up through the gateway"
    return False, "name was not looked up through the gateway"


def _relay(source: socket.socket, target: socket.socket) -> None:
    try:
        while True:
            chunk = source.recv(65536)
            if not chunk:
                break
            target.sendall(chunk)
    except OSError:
        pass
    finally:
        try:
            target.shutdown(socket.SHUT_WR)
        except OSError:
            pass


@dataclass
class ProxyContext:
    username: str
    rules: DomainRules
    learned_addresses: LearnedAddresses
    learned_names: LearnedNames
    log: RequestLog
    learned_ech: Optional[LearnedEchConfigs] = None
    name_addresses: Optional[LearnedNameAddresses] = None
    # Opens the upstream connection. Injected by tests; production uses the default.
    connect: Callable[[Tuple[str, int], float], socket.socket] = socket.create_connection


def _note(ctx: ProxyContext, message: str) -> None:
    """Writes a connection-level event to the service log (journal), for diagnosis."""
    print(f"[Family Linux] tls {ctx.username}: {message}", file=sys.stderr, flush=True)


def handle_connection(client: socket.socket, ctx: ProxyContext) -> None:
    """Reads the first bytes, decides, then relays or closes."""
    with client:
        try:
            address, port = original_destination(client)
        except OSError as exc:
            _note(ctx, f"no original destination: {exc}")
            return
        client.settimeout(HELLO_TIMEOUT)
        buffered = b""
        name: Optional[str] = None
        ech = False
        ech_config_id: Optional[int] = None
        try:
            while True:
                chunk = client.recv(4096)
                if not chunk:
                    _note(ctx, f"client closed before a complete hello to {address}:{port}")
                    return
                buffered += chunk
                if port == 443:
                    info = parse_client_hello(buffered)
                    if info is not None:
                        name, ech, ech_config_id = info.sni, info.ech, info.ech_config_id
                        break
                else:
                    host = parse_http_host(buffered)
                    if host is not None:
                        name = host or None
                        break
                if len(buffered) > HELLO_LIMIT:
                    _note(ctx, f"hello larger than {HELLO_LIMIT} bytes to {address}:{port}")
                    return
        except (OSError, ValueError) as exc:
            _note(ctx, f"could not read hello to {address}:{port}: {exc}")
            return

        allowed, reason = decide(
            ctx.rules, ctx.learned_addresses, ctx.learned_names, address, name, ech,
            ech_config_id=ech_config_id, learned_ech=ctx.learned_ech,
        )
        _note(ctx, f"{address}:{port} name={name!r} ech={ech} -> {'allow' if allowed else 'refuse'} ({reason})")
        if not allowed:
            if name:
                ctx.log.record(ctx.username, name, reason)
            return

        # Try the original destination, then the name's other allowed addresses. A browser does
        # this itself when a connection fails, but here the connection was already accepted.
        upstream = None
        candidates = connection_candidates(address, name, ctx)
        for index, candidate in enumerate(candidates):
            timeout = FALLBACK_CONNECT_TIMEOUT if index < len(candidates) - 1 else TCP_TIMEOUT
            try:
                upstream = ctx.connect((candidate, port), timeout)
            except OSError as exc:
                _note(ctx, f"upstream connect to {candidate}:{port} failed: {exc}")
                continue
            if candidate != str(ipaddress.ip_address(address)):
                _note(ctx, f"{name}: connected to {candidate}:{port} instead of {address}:{port}")
            break
        if upstream is None:
            return
        if port != 443:
            buffered = force_http_connection_close(buffered)
        with upstream:
            # The connect timeout must not outlive the connect: a relayed connection can sit
            # idle between requests (HTTP/2 keeps connections open), and a timeout would close it.
            upstream.settimeout(None)
            upstream.sendall(buffered)
            client.settimeout(None)
            outbound = threading.Thread(target=_relay, args=(client, upstream), daemon=True)
            outbound.start()
            _relay(upstream, client)
            outbound.join(timeout=TCP_TIMEOUT)


def serve(host: str, port: int, ctx: ProxyContext, family: int = socket.AF_INET) -> None:
    listener = socket.socket(family, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    listener.bind((host, port))
    listener.listen(64)
    slots = threading.BoundedSemaphore(MAX_PROXY_CONNECTIONS)

    def run_connection(sock: socket.socket) -> None:
        try:
            handle_connection(sock, ctx)
        finally:
            slots.release()

    while True:
        conn, _ = listener.accept()
        if not slots.acquire(blocking=False):
            conn.close()
            continue
        threading.Thread(target=run_connection, args=(conn,), daemon=True).start()
