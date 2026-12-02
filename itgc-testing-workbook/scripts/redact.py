"""Strip identity data from Lynis output before it is saved.

The scan runs on a disposable machine. The report still contains the
hostname, a host id, addresses, and a few local paths. Those do not
belong in a public repo.
"""

from __future__ import annotations

import re

HOST_LABEL = "disposable-test-host"
_GENERIC_NAMES = {"localhost", "localhost.localdomain", HOST_LABEL}

_MAC = re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")
_PRIVATE_IPV4 = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|198\.1[89]\.\d{1,3}\.\d{1,3})\b"
)
_IPV6_LINK_LOCAL = re.compile(r"\bfe80:[0-9a-fA-F:]+\b")
_HOSTID_VALUE = re.compile(r"\b[0-9a-fA-F]{40}\b")
_HASH_PREFIX = re.compile(r"\$(?:1|5|6|y)\$[^\s]+")
_SECRET_HINT = re.compile(
    r"(?i)(AKIA[0-9A-Z]{16}|github_pat_[A-Za-z0-9_]+|ghp_[A-Za-z0-9]+"
    r"|x-access-token|BEGIN (?:OPENSSH |RSA )?PRIVATE KEY)"
)
_LOCAL_TOOL = (
    "pod-daemon",
    "/run/cursor",
    "ssh-auth-sock",
    "anyrun",
    "cursor-agent",
    "cursor_agent",
    "install-cursor-artifact",
)


def redact_text(text: str, hostname: str, fqdn: str = "") -> str:
    lines = [_redact_line(line, hostname, fqdn) for line in text.splitlines()]
    cleaned = "\n".join(lines)
    if text.endswith("\n"):
        cleaned += "\n"
    cleaned = _MAC.sub("redacted-mac", cleaned)
    cleaned = _PRIVATE_IPV4.sub("redacted-ip", cleaned)
    cleaned = _IPV6_LINK_LOCAL.sub("redacted-ipv6", cleaned)
    cleaned = _HASH_PREFIX.sub("redacted-hash", cleaned)
    cleaned = _redact_hostids(cleaned)
    return cleaned


def find_leaks(text: str, hostname: str, fqdn: str = "") -> list[str]:
    """Return human-readable leak descriptions. Empty means the text is safe to keep."""
    leaks = []
    if hostname and re.search(rf"(?m)^hostname={re.escape(hostname)}\s*$", text):
        leaks.append(f"hostname field still contains {hostname}")
    if fqdn and fqdn.lower() not in _GENERIC_NAMES and fqdn != hostname and fqdn in text:
        leaks.append("fqdn still present")
    if _MAC.search(text):
        leaks.append("MAC address still present")
    if _PRIVATE_IPV4.search(text):
        leaks.append("private or benchmark IP still present")
    if _IPV6_LINK_LOCAL.search(text):
        leaks.append("link-local IPv6 address still present")
    if _HASH_PREFIX.search(text):
        leaks.append("password hash prefix still present")
    if _SECRET_HINT.search(text):
        leaks.append("token or private key marker still present")
    for marker in _LOCAL_TOOL:
        if marker in text:
            leaks.append(f"local tool marker still present: {marker}")
    if re.search(r"(?i)hostid[=: ].*[0-9a-f]{32}", text):
        leaks.append("hostid value still present")
    return leaks


def _redact_line(line: str, hostname: str, fqdn: str) -> str:
    if any(marker in line for marker in _LOCAL_TOOL):
        stamp = _timestamp(line)
        if stamp:
            return f"{stamp} Result: local environment detail redacted"
        return "local environment detail redacted"

    if "Found listening info:" in line:
        stamp = _timestamp(line)
        if stamp:
            return f"{stamp} Found listening info: redacted"
        return "Found listening info: redacted"

    if line.startswith("network_listen_port[]="):
        return "network_listen_port[]=redacted"
    if line.startswith("network_mac_address[]="):
        return "network_mac_address[]=redacted"
    if line.startswith("nameserver[]=") or line.startswith("default_gateway[]="):
        key = line.split("=", 1)[0]
        return f"{key}=redacted"
    if line.startswith("network_ipv4_address[]="):
        value = line.split("=", 1)[1].strip()
        if value == "127.0.0.1":
            return line
        return "network_ipv4_address[]=redacted"
    if line.startswith("network_ipv6_address[]="):
        value = line.split("=", 1)[1].strip()
        if value == "::1":
            return line
        return "network_ipv6_address[]=redacted"
    if line.startswith("hostid="):
        return "hostid=redacted-hostid"
    if line.startswith("hostname="):
        return f"hostname={HOST_LABEL}"

    line = _replace_hostname_phrases(line, hostname)
    if fqdn and fqdn != hostname:
        line = _replace_hostname_phrases(line, fqdn)
    return line


def _replace_hostname_phrases(line: str, hostname: str) -> str:
    if not hostname or hostname.lower() in _GENERIC_NAMES:
        return line
    escaped = re.escape(hostname)
    line = re.sub(rf"(Hostname:\s+){escaped}\b", rf"\1{HOST_LABEL}", line)
    line = re.sub(rf"(hostname \(){escaped}(\))", rf"\1{HOST_LABEL}\2", line)
    line = re.sub(rf"(entry for ){escaped}( in\b)", rf"\1{HOST_LABEL}\2", line)
    line = re.sub(rf"(\.vnc/){escaped}(:)", r"\1redacted\2", line)
    # A unique hostname can be replaced everywhere. Short names like "cursor"
    # also appear inside ordinary binary names, so those stay contextual.
    if hostname.lower() not in {"cursor", "ubuntu", "root", "localhost"}:
        line = line.replace(hostname, HOST_LABEL)
    return line


def _redact_hostids(text: str) -> str:
    def swap(match: re.Match[str]) -> str:
        prefix = match.group(1)
        return f"{prefix}redacted-hostid"

    text = re.sub(r"(?i)(hostid[=:]\s*)([0-9a-f]{32,64})", swap, text)
    text = re.sub(r"(?i)(Found HostID:\s*)([0-9a-f]{32,64})", swap, text)
    text = re.sub(r"(?i)(HostID )([0-9a-f]{32,64})", swap, text)
    # Hardware-address sentences already lost the MAC. Drop a bare 40-char
    # host id if one is still sitting next to the word HostID.
    text = re.sub(
        r"(?i)(HostID[^0-9a-fA-F]{0,12})" + _HOSTID_VALUE.pattern,
        r"\1redacted-hostid",
        text,
    )
    return text


def _timestamp(line: str) -> str:
    match = re.match(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})", line)
    return match.group(1) if match else ""


def self_test() -> None:
    sample = "\n".join(
        [
            "hostname=cursor",
            "hostid=aacba2ebf53bf61a8e5a586ad9b8ef423758c15b",
            "2026-12-02 16:25:24 Hostname:                  cursor",
            "2026-12-02 16:25:30 Result: using domain name from FQDN hostname (cursor)",
            "2026-12-02 16:25:30 Result: Found entry for cursor in /etc/hosts",
            "Binary: /bin/xfce4-find-cursor",
            "Binary: /usr/local/bin/cursor_agent_store_fuse_version",
            "network_ipv4_address[]=172.30.0.2",
            "network_ipv4_address[]=127.0.0.1",
            "network_mac_address[]=82:2b:38:3d:bc:d0",
            "nameserver[]=198.18.0.53",
            "2026-12-02 16:25:37 Found IPv4 address: 172.30.0.2",
            "2026-12-02 16:25:37 Found listening info: 0.0.0.0:2375|tcp|pod-daemon|",
            "2026-12-02 16:25:28 Result: cmdline found = /tini -- /anyrun-init /pod-daemon",
            "Found package: libxcursor1:amd64 (version: 1:1.2.1-1build1)",
            "package version that must survive 2.42-4ubuntu2.10",
        ]
    )
    cleaned = redact_text(sample, "cursor")
    leaks = find_leaks(cleaned, "cursor")
    if leaks:
        raise SystemExit("redaction self-test leaks: " + "; ".join(leaks))
    if "xfce4-find-cursor" not in cleaned:
        raise SystemExit("redaction self-test removed an ordinary binary name")
    if "libxcursor1" not in cleaned or "2.42-4ubuntu2.10" not in cleaned:
        raise SystemExit("redaction self-test damaged package versions")
    if "127.0.0.1" not in cleaned:
        raise SystemExit("redaction self-test removed loopback")
    if "disposable-test-host" not in cleaned:
        raise SystemExit("redaction self-test did not label the host")
    if "pod-daemon" in cleaned or "anyrun" in cleaned or "cursor_agent" in cleaned:
        raise SystemExit("redaction self-test kept a local tool path")
    localhost_case = redact_text("hostname=cursor\nlocalhost-mapped-to=127.0.0.1\n", "cursor", "localhost")
    if find_leaks(localhost_case, "cursor", "localhost"):
        raise SystemExit("redaction self-test flagged the generic name localhost")
    if "localhost-mapped-to" not in localhost_case:
        raise SystemExit("redaction self-test removed a localhost mapping line")
