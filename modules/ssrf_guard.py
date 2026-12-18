"""SSRF defense, DNS validation, and DNS-rebinding-safe outbound HTTP/TLS helper."""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from typing import Any
from urllib.parse import urljoin, urlsplit

ALLOWED_OUTBOUND_SCHEMES = {"http", "https"}
MAX_REDIRECT_HOPS = 5
MAX_RESPONSE_BYTES = 32 * 1024  # 32 KB max passive inspection read
DEFAULT_CONNECT_TIMEOUT = 4.0

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
}

BLOCKED_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".arpa",
)

CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
CLOUD_METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("fd00:ec2::254"),
}


def is_ip_public_and_safe(ip_str: str) -> tuple[bool, str | None]:
    """Verify an IP literal is globally routable and not internal/metadata/reserved."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip("[]"))
    except ValueError:
        return False, f"Invalid IP address '{ip_str}'."

    # Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    if ip_obj in CLOUD_METADATA_IPS:
        return False, f"Blocked cloud metadata IP ({ip_obj})."
    if ip_obj.is_loopback:
        return False, f"Blocked loopback IP ({ip_obj})."
    if ip_obj.is_private:
        return False, f"Blocked private network IP ({ip_obj})."
    if ip_obj.is_link_local:
        return False, f"Blocked link-local IP ({ip_obj})."
    if ip_obj.is_multicast:
        return False, f"Blocked multicast IP ({ip_obj})."
    if ip_obj.is_reserved:
        return False, f"Blocked reserved IP ({ip_obj})."
    if ip_obj.is_unspecified:
        return False, f"Blocked unspecified IP ({ip_obj})."
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in CGNAT_NETWORK:
        return False, f"Blocked shared/CGNAT IP ({ip_obj})."
    if not ip_obj.is_global:
        return False, f"Blocked non-global IP ({ip_obj})."

    return True, None


def _is_hostname_blocked(hostname: str) -> str | None:
    host = hostname.lower().rstrip(".")
    if not host:
        return "Empty hostname."
    if any(ch.isspace() or ord(ch) < 32 for ch in host):
        return "Hostname contains invalid whitespace or control characters."
    if host in BLOCKED_HOSTNAMES or any(host.endswith(sfx) for sfx in BLOCKED_SUFFIXES):
        return f"Blocked internal/local hostname '{host}'."
    return None


def _parse_ip_obfuscated_literal(hostname: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Detect IPv4/IPv6 or decimal/hex integer IP literals before DNS lookup."""
    stripped = hostname.strip("[]")
    try:
        return ipaddress.ip_address(stripped)
    except ValueError:
        pass
    if stripped.isdigit():
        val = int(stripped)
        if 0 <= val <= 0xFFFFFFFF:
            return ipaddress.ip_address(val)
    if stripped.lower().startswith("0x"):
        try:
            val = int(stripped, 16)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.ip_address(val)
        except ValueError:
            pass
    return None


def validate_public_url(
    url: str, *, resolve_dns: bool = True
) -> dict[str, Any]:
    """Validate URL syntax, scheme, hostname, and resolved public IP addresses.

    Returns dict with keys:
      allowed (bool), reason (str | None), scheme (str), hostname (str),
      port (int), resolved_ips (list[str]), pinned_ip (str | None)
    """
    if not url or not isinstance(url, str):
        return {"allowed": False, "reason": "Empty or non-string URL.", "resolved_ips": [], "pinned_ip": None}

    if any(ch.isspace() or ord(ch) < 32 for ch in url.strip()):
        return {"allowed": False, "reason": "URL contains whitespace or control characters.", "resolved_ips": [], "pinned_ip": None}

    try:
        parsed = urlsplit(url.strip())
        port = parsed.port
    except ValueError as exc:
        return {"allowed": False, "reason": f"Malformed URL: {exc}", "resolved_ips": [], "pinned_ip": None}

    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_OUTBOUND_SCHEMES:
        return {"allowed": False, "reason": f"Disallowed scheme '{scheme}'. Only HTTP and HTTPS are allowed.", "resolved_ips": [], "pinned_ip": None}

    hostname = (parsed.hostname or "").lower().strip()
    blocked_msg = _is_hostname_blocked(hostname)
    if blocked_msg:
        return {"allowed": False, "reason": blocked_msg, "resolved_ips": [], "pinned_ip": None}

    resolved_port = port or (443 if scheme == "https" else 80)

    # Reject single-label hostnames unless IP literal (e.g. intranet hostnames)
    literal_ip = _parse_ip_obfuscated_literal(hostname)
    if literal_ip is not None:
        ok, err = is_ip_public_and_safe(str(literal_ip))
        if not ok:
            return {"allowed": False, "reason": err, "resolved_ips": [str(literal_ip)], "pinned_ip": None}
        return {
            "allowed": True,
            "reason": None,
            "scheme": scheme,
            "hostname": hostname,
            "port": resolved_port,
            "resolved_ips": [str(literal_ip)],
            "pinned_ip": str(literal_ip),
        }

    if "." not in hostname:
        return {"allowed": False, "reason": f"Single-label internal hostname '{hostname}' is not permitted.", "resolved_ips": [], "pinned_ip": None}

    if not resolve_dns:
        return {
            "allowed": True,
            "reason": None,
            "scheme": scheme,
            "hostname": hostname,
            "port": resolved_port,
            "resolved_ips": [],
            "pinned_ip": None,
        }

    try:
        ascii_host = hostname.encode("idna").decode("ascii")
        addr_info = socket.getaddrinfo(ascii_host, resolved_port, type=socket.SOCK_STREAM)
    except (UnicodeError, socket.gaierror, OSError) as exc:
        return {
            "allowed": False,
            "reason": f"DNS resolution failed for '{hostname}': {exc}",
            "scheme": scheme,
            "hostname": hostname,
            "port": resolved_port,
            "resolved_ips": [],
            "pinned_ip": None,
        }

    resolved_ips: list[str] = []
    for entry in addr_info:
        sockaddr = entry[4]
        if not sockaddr:
            continue
        ip_candidate = str(sockaddr[0]).split("%")[0]
        if ip_candidate not in resolved_ips:
            resolved_ips.append(ip_candidate)

    if not resolved_ips:
        return {
            "allowed": False,
            "reason": f"No IP addresses resolved for '{hostname}'.",
            "scheme": scheme,
            "hostname": hostname,
            "port": resolved_port,
            "resolved_ips": [],
            "pinned_ip": None,
        }

    # Every resolved address must be safe/public (blocks DNS rebinding/dual-homed internal records)
    for ip_str in resolved_ips:
        ok, err = is_ip_public_and_safe(ip_str)
        if not ok:
            return {
                "allowed": False,
                "reason": f"SSRF protection blocked resolved address for '{hostname}': {err}",
                "scheme": scheme,
                "hostname": hostname,
                "port": resolved_port,
                "resolved_ips": resolved_ips,
                "pinned_ip": None,
            }

    return {
        "allowed": True,
        "reason": None,
        "scheme": scheme,
        "hostname": ascii_host,
        "port": resolved_port,
        "resolved_ips": resolved_ips,
        "pinned_ip": resolved_ips[0],
    }


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection pinned to a validated IP to prevent DNS rebinding."""

    def __init__(self, host: str, port: int, pinned_ip: str, timeout: float = DEFAULT_CONNECT_TIMEOUT):
        super().__init__(host=host, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = self._create_connection(
            (self._pinned_ip, self.port), self.timeout, self.source_address
        )
        if self._tunnel_host:
            self._tunnel()


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection pinned to a validated IP while preserving SNI and Host header."""

    def __init__(
        self,
        host: str,
        port: int,
        pinned_ip: str,
        context: ssl.SSLContext,
        timeout: float = DEFAULT_CONNECT_TIMEOUT,
    ):
        super().__init__(host=host, port=port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = self._create_connection(
            (self._pinned_ip, self.port), self.timeout, self.source_address
        )
        if self._tunnel_host:
            self._tunnel()
        server_hostname = self._tunnel_host or self.host
        self.sock = self._context.wrap_socket(self.sock, server_hostname=server_hostname)


def safe_fetch_url_metadata(
    url: str,
    *,
    timeout: float = DEFAULT_CONNECT_TIMEOUT,
    max_redirects: int = MAX_REDIRECT_HOPS,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> dict[str, Any]:
    """Perform a DNS-rebinding-safe passive HTTP/HTTPS inspection without auto-execution.

    Follows redirects manually up to `max_redirects`, re-validating every hop.
    """
    current_url = url.strip()
    redirect_chain: list[dict[str, Any]] = []
    visited: set[str] = set()
    tls_context = ssl.create_default_context()

    for hop in range(max_redirects + 1):
        if current_url in visited:
            return {
                "success": False,
                "blocked_by_ssrf": False,
                "error": "Redirect loop detected.",
                "final_url": current_url,
                "redirect_chain": redirect_chain,
                "headers": {},
                "status_code": None,
                "body_snippet": "",
                "content_type": "",
                "resolved_ips": [],
            }
        visited.add(current_url)

        check = validate_public_url(current_url, resolve_dns=True)
        if not check["allowed"]:
            return {
                "success": False,
                "blocked_by_ssrf": True,
                "error": check["reason"],
                "final_url": current_url,
                "redirect_chain": redirect_chain,
                "headers": {},
                "status_code": None,
                "body_snippet": "",
                "content_type": "",
                "resolved_ips": check.get("resolved_ips", []),
            }

        parsed = urlsplit(current_url)
        target_path = parsed.path or "/"
        if parsed.query:
            target_path = f"{target_path}?{parsed.query}"

        conn: http.client.HTTPConnection | None = None
        try:
            if check["scheme"] == "https":
                conn = _PinnedHTTPSConnection(
                    host=check["hostname"],
                    port=check["port"],
                    pinned_ip=check["pinned_ip"],
                    context=tls_context,
                    timeout=timeout,
                )
            else:
                conn = _PinnedHTTPConnection(
                    host=check["hostname"],
                    port=check["port"],
                    pinned_ip=check["pinned_ip"],
                    timeout=timeout,
                )

            conn.request(
                "GET",
                target_path,
                headers={
                    "User-Agent": "QR-Shield-Security-Inspector/2.0 (Passive-Check)",
                    "Accept": "text/html,application/xhtml+xml;q=0.8,*/*;q=0.5",
                    "Accept-Encoding": "identity",
                    "Connection": "close",
                },
            )
            resp = conn.getresponse()
            raw_headers = {k.lower(): v for k, v in resp.getheaders()}
            status_code = resp.status
            content_type = raw_headers.get("content-type", "")

            # Read at most max_bytes only if HTML to inspect passive title/form signals
            body_bytes = b""
            if "text/html" in content_type.lower() and status_code < 400:
                body_bytes = resp.read(max_bytes)

            if status_code in (301, 302, 303, 307, 308) and "location" in raw_headers:
                next_url = urljoin(current_url, raw_headers["location"].strip())
                redirect_chain.append(
                    {
                        "hop": hop + 1,
                        "from_url": current_url,
                        "status_code": status_code,
                        "to_url": next_url,
                        "ip": check["pinned_ip"],
                    }
                )
                current_url = next_url
                continue

            return {
                "success": True,
                "blocked_by_ssrf": False,
                "error": None,
                "final_url": current_url,
                "redirect_chain": redirect_chain,
                "headers": raw_headers,
                "status_code": status_code,
                "body_snippet": body_bytes.decode("utf-8", errors="replace"),
                "content_type": content_type,
                "resolved_ips": check["resolved_ips"],
                "pinned_ip": check["pinned_ip"],
            }
        except (ssl.SSLError, TimeoutError, socket.timeout, OSError, http.client.HTTPException) as exc:
            return {
                "success": False,
                "blocked_by_ssrf": False,
                "error": f"{type(exc).__name__}: {exc}",
                "final_url": current_url,
                "redirect_chain": redirect_chain,
                "headers": {},
                "status_code": None,
                "body_snippet": "",
                "content_type": "",
                "resolved_ips": check.get("resolved_ips", []),
            }
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    return {
        "success": False,
        "blocked_by_ssrf": False,
        "error": f"Exceeded maximum redirect limit ({max_redirects}).",
        "final_url": current_url,
        "redirect_chain": redirect_chain,
        "headers": {},
        "status_code": None,
        "body_snippet": "",
        "content_type": "",
        "resolved_ips": [],
    }
