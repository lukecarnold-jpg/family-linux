"""Browser policy enforcement for Family Linux.

Generates managed enterprise policies for Firefox and Chromium:
- Enforces Google SafeSearch and YouTube Restricted Mode in Chromium-based browsers (every browser
  also gets SafeSearch from the children's DNS gateway, see dns_gateway.safe_search_target)
- Disables private/incognito browsing
- Disables browser developer tools
- Restricts extension installation
- Implements URL blocklists and allowlists
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, Any, Optional

from family_linux.models import WebFilterPolicy
from family_linux.security.adapter import SystemAdapter

# Firefox ESR (the Debian package). Firefox reads a policies.json from its own distribution folder,
# and from /etc on Linux. All three copies are written; about:policies shows which one is in use.
FIREFOX_POLICY_PATH = Path("/usr/lib/firefox-esr/distribution/policies.json")
FIREFOX_ETC_POLICY_PATHS = [
    Path("/etc/firefox/policies/policies.json"),
    Path("/etc/firefox-esr/policies/policies.json"),
]
CHROMIUM_POLICY_PATH = Path("/etc/chromium/policies/managed/family-policy.json")
CHROME_POLICY_PATH = Path("/etc/opt/chrome/policies/managed/family-policy.json")
# Other Chromium-based browsers read the same policy format from their own directory.
BRAVE_POLICY_PATH = Path("/etc/brave/policies/managed/family-policy.json")
EDGE_POLICY_PATH = Path("/etc/opt/edge/policies/managed/family-policy.json")


class BrowserPolicyManager:
    """Configures system-wide browser security policies."""

    def __init__(self, adapter: Optional[SystemAdapter] = None):
        self.adapter = adapter or SystemAdapter()

    def generate_firefox_policy(self, web_filter: WebFilterPolicy) -> Dict[str, Any]:
        """Generates Firefox distribution/policies.json dictionary.

        URL block and allow rules are per child and enforced by the DNS gateway, because
        managed browser policy applies to every user on the machine.
        """
        policies: Dict[str, Any] = {
            "DisablePrivateBrowsing": web_filter.block_incognito,
            "DisableDeveloperTools": web_filter.disable_developer_tools,
            "DisableSafeMode": True,
            "InstallAddonsPermission": {
                "Default": not web_filter.disable_extensions_install
            },
            "SearchSuggestEnabled": True,
            "DNSOverHTTPS": {"Enabled": False, "Locked": True},
            "Preferences": {
                "browser.urlbar.suggest.searches": {"Value": True, "Status": "locked"},
                "network.trr.mode": {"Value": 5, "Status": "locked"},  # Disable DoH to preserve local parent DNS filtering
                # Encrypted Client Hello hides the site name the child's filter checks, so the
                # filter refuses those connections; with it off, those sites load.
                "network.dns.echconfig.enabled": {"Value": False, "Status": "locked"},
                "network.dns.http3_echconfig.enabled": {"Value": False, "Status": "locked"},
            },
            # A proxy on a port the filter does not watch would carry every site past it
            "Proxy": {"Mode": "none", "Locked": True},
        }

        return {"policies": policies}

    def generate_chromium_policy(self, web_filter: WebFilterPolicy) -> Dict[str, Any]:
        """Generates Chromium / Google Chrome managed JSON dictionary.

        URL block and allow rules are per child and enforced by the DNS gateway, because
        managed browser policy applies to every user on the machine.
        """
        policy: Dict[str, Any] = {
            # 1 = Incognito disabled, 0 = enabled
            "IncognitoModeAvailability": 1 if web_filter.block_incognito else 0,
            # 2 = Developer tools disabled
            "DeveloperToolsAvailability": 2 if web_filter.disable_developer_tools else 1,
            "ForceGoogleSafeSearch": web_filter.safe_search_enforced,
            "ForceYouTubeRestrict": 2 if web_filter.safe_search_enforced else 0,  # 2 = Strict
            "DnsOverHttpsMode": "off",  # Keep local DNS filter active
            # Encrypted Client Hello (on by default in Chrome) hides the site name the child's filter
            # checks, so the filter refuses those connections; with it off, those sites load.
            "EncryptedClientHelloEnabled": False,
            # Guest windows are private windows by another name
            "BrowserGuestModeEnabled": not web_filter.block_incognito,
            # A proxy on a port the filter does not watch would carry every site past it
            "ProxySettings": {"ProxyMode": "direct"},
        }

        if web_filter.disable_extensions_install:
            policy["ExtensionInstallBlocklist"] = ["*"]

        return policy

    def generate_brave_policy(self, web_filter: WebFilterPolicy) -> Dict[str, Any]:
        """Brave: the Chromium policy, plus no Tor windows.

        Brave's private windows with Tor send traffic the gateway cannot check, so they are
        turned off. Without this policy Brave also kept its own secure DNS, private windows and
        developer tools for children.
        """
        policy = self.generate_chromium_policy(web_filter)
        policy["TorDisabled"] = True
        return policy

    def apply_browser_policies(self, web_filter: WebFilterPolicy) -> None:
        """Writes browser policies to their respective system directories."""
        # 1. Firefox ESR
        ff_content = json.dumps(self.generate_firefox_policy(web_filter), indent=2)
        self.adapter.write_system_file(FIREFOX_POLICY_PATH, ff_content)
        for path in FIREFOX_ETC_POLICY_PATHS:
            self.adapter.write_system_file(path, ff_content)

        # 2. Chromium / Chrome
        chrom_content = json.dumps(self.generate_chromium_policy(web_filter), indent=2)
        self.adapter.write_system_file(CHROMIUM_POLICY_PATH, chrom_content)
        self.adapter.write_system_file(CHROME_POLICY_PATH, chrom_content)
        self.adapter.write_system_file(EDGE_POLICY_PATH, chrom_content)

        # 3. Brave
        brave_content = json.dumps(self.generate_brave_policy(web_filter), indent=2)
        self.adapter.write_system_file(BRAVE_POLICY_PATH, brave_content)
