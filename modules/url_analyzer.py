"""URL parsing, normalization, and heuristic security analysis module."""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import unquote, urlsplit

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "adf.ly",
    "tiny.cc",
    "rb.gy",
    "shorturl.at",
    "cutt.ly",
    "rebrand.ly",
    "s.id",
    "v.gd",
    "qr.ae",
    "lnkd.in",
    "t.ly",
    "short.io",
    "bl.ink",
    "clck.ru",
    "x.co",
    "u.to",
    "tiny.one",
    "shrtco.de",
    "mcaf.ee",
    "su.pr",
    "bit.do",
    "1url.com",
    "short.cm",
}

MULTI_PART_PUBLIC_SUFFIXES = {
    "co.uk",
    "org.uk",
    "gov.uk",
    "ac.uk",
    "co.in",
    "org.in",
    "gov.in",
    "ac.in",
    "net.in",
    "com.au",
    "net.au",
    "org.au",
    "edu.au",
    "co.jp",
    "ne.jp",
    "or.jp",
    "com.br",
    "com.sg",
    "co.za",
    "com.mx",
}

RISKY_TLDS = {
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "xyz",
    "top",
    "click",
    "loan",
    "work",
    "zip",
    "mov",
    "icu",
    "buzz",
    "support",
    "cam",
    "rest",
    "fit",
    "vip",
    "monster",
    "cfd",
    "sbs",
}

DANGEROUS_SCHEMES = {"javascript", "data", "vbscript", "file"}

BRAND_OFFICIAL_DOMAINS: dict[str, set[str]] = {
    "paypal": {"paypal.com", "paypal.me"},
    "google": {"google.com", "google.co.in", "google.co.uk", "accounts.google.com", "gmail.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amzn.to"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com", "wa.me"},
    "linkedin": {"linkedin.com"},
    "github": {"github.com"},
    "dropbox": {"dropbox.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "chase": {"chase.com"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com"},
    "citibank": {"citibank.com", "citi.com"},
    "hsbc": {"hsbc.com", "hsbc.co.uk"},
    "sbi": {"onlinesbi.sbi", "sbi.co.in"},
    "hdfc": {"hdfcbank.com"},
    "icici": {"icicibank.com"},
    "paytm": {"paytm.com"},
    "phonepe": {"phonepe.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
    "metamask": {"metamask.io"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    "adobe": {"adobe.com"},
}

TYPOSQUAT_PATTERNS: list[tuple[str, str]] = [
    (r"paypa[1l!]", "paypal"),
    (r"g[0o]{2}gl[e3]", "google"),
    (r"micr[0o]s[0o]ft|rnicrosoft", "microsoft"),
    (r"app[1l]e", "apple"),
    (r"arnaz[0o]n|amaz[0o]n", "amazon"),
    (r"netf[1l]ix", "netflix"),
    (r"faceb[0o]{2}k", "facebook"),
    (r"[1l]nstagram", "instagram"),
    (r"c[0o]inbase", "coinbase"),
    (r"b[1l]nance", "binance"),
    (r"whatsapp[-_]?web", "whatsapp"),
]

PHISHING_KEYWORDS = {
    "login",
    "signin",
    "sign-in",
    "log-in",
    "verify",
    "verification",
    "update",
    "secure",
    "security",
    "account",
    "banking",
    "wallet",
    "confirm",
    "password",
    "credential",
    "urgent",
    "suspended",
    "unlock",
    "recover",
    "bonus",
    "claim",
    "prize",
    "gift",
    "kyc",
    "otp",
    "webscr",
    "billing",
    "invoice",
    "authenticate",
}

BARE_DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}(?::\d{1,5})?(?:[/?#][^\s]*)?$"
)
BARE_IPV4_RE = re.compile(
    r"^(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:[/?#][^\s]*)?$"
)
SCHEME_PREFIX_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):")
PERCENT_ENCODED_RE = re.compile(r"%[0-9a-fA-F]{2}")
EMBEDDED_URL_RE = re.compile(r"https?://", re.IGNORECASE)
WHITESPACE_OR_CTRL_RE = re.compile(r"[\s\x00-\x1f\x7f]")


def _extract_registrable_domain(hostname: str) -> tuple[str, int]:
    """Return (registrable_domain, subdomain_count) from a lowercase hostname."""
    cleaned = hostname.rstrip(".")
    labels = [lbl for lbl in cleaned.split(".") if lbl]
    if len(labels) <= 1:
        return cleaned, 0

    last_two = ".".join(labels[-2:])
    if last_two in MULTI_PART_PUBLIC_SUFFIXES and len(labels) >= 3:
        reg_domain = ".".join(labels[-3:])
        sub_labels = labels[:-3]
    else:
        reg_domain = last_two
        sub_labels = labels[:-2]

    # Do not count a sole leading 'www' as suspicious subdomain depth
    effective_subdomains = [s for idx, s in enumerate(sub_labels) if not (idx == 0 and s == "www")]
    return reg_domain, len(effective_subdomains)


def _is_ip_hostname(hostname: str) -> tuple[bool, str | None]:
    """Detect standard IPv4/IPv6 addresses as well as hex/decimal/octal obfuscated IPs."""
    stripped = hostname.strip("[]")
    if not stripped:
        return False, None

    try:
        ip_obj = ipaddress.ip_address(stripped)
        return True, f"IPv{ip_obj.version} literal ({stripped})"
    except ValueError:
        pass

    # Decimal integer IP (e.g. http://2130706433)
    if stripped.isdigit():
        try:
            val = int(stripped)
            if 0 <= val <= 0xFFFFFFFF:
                return True, f"Decimal-encoded IPv4 address ({stripped})"
        except ValueError:
            pass

    # Hex integer IP (e.g. http://0x7f000001)
    if re.fullmatch(r"0x[0-9a-fA-F]+", stripped):
        return True, f"Hex-encoded IP address ({stripped})"

    # Dotted hex/octal IP (e.g. 0x7f.0.0.1 or 0177.0.0.1)
    parts = stripped.split(".")
    if len(parts) == 4 and all(
        re.fullmatch(r"(?:0x[0-9a-fA-F]+|0[0-7]+|\d+)", p) for p in parts
    ):
        return True, f"Obfuscated dotted IP address ({stripped})"

    return False, None


def _classify_payload(raw_text: str) -> tuple[str, str, str | None]:
    """Classify QR payload into structured categories.

    Categories: 'url', 'non_http_scheme', 'malformed_url', 'wifi_config',
    'contact_card', 'phone_number', 'email_address', 'plain_text'.
    Returns (content_type, analysis_target, note).
    """
    text = raw_text.strip()
    if not text:
        return "plain_text", "", "Empty payload"

    upper = text.upper()
    if upper.startswith("WIFI:"):
        return "wifi_config", text, "Wi-Fi network configuration QR payload."
    if upper.startswith(("BEGIN:VCARD", "MECARD:")):
        return "contact_card", text, "Contact card (vCard / MECARD) QR payload."

    # Check explicit scheme prefix (e.g. http:, https:, javascript:, data:, tel:, mailto:)
    scheme_match = SCHEME_PREFIX_RE.match(text)
    if scheme_match:
        scheme = scheme_match.group(1).lower()
        if scheme in DANGEROUS_SCHEMES:
            return "non_http_scheme", text, f"Executable or local URI scheme '{scheme}:' detected."
        if scheme == "tel":
            return "phone_number", text, "Telephone dialer URI ('tel:') detected."
        if scheme == "mailto":
            return "email_address", text, "Email compose URI ('mailto:') detected."
        if scheme in {"http", "https", "ftp"}:
            if not text.lower().startswith(f"{scheme}://"):
                return "malformed_url", text, f"Missing '://' after scheme '{scheme}:'."
            return "url", text, None
        # Other schemes like sms:, geo:, intent:
        if "://" in text:
            return "non_http_scheme", text, f"Non-web URI scheme '{scheme}://' detected."
        return "plain_text", text, f"Structured text / URI with '{scheme}:' prefix."

    # Check malformed scheme-like strings (e.g. 'ht tp://...', 'http//example.com')
    if "://" in text or text.lower().startswith(("http//", "https//")):
        return "malformed_url", text, "Malformed protocol separator in URL."

    # Bare domain or bare IPv4 URL without scheme
    if not WHITESPACE_OR_CTRL_RE.search(text):
        if BARE_DOMAIN_RE.match(text) or BARE_IPV4_RE.match(text):
            return "url", f"http://{text}", "Scheme omitted (assumed HTTP for structural inspection)."

    # Plain phone number string
    if re.fullmatch(r"\+?\d[\d\s().-]{5,20}\d", text):
        return "phone_number", text, "Phone number payload detected."

    return "plain_text", text, "Payload does not appear to be a web URL."


def analyze_payload(raw_payload: str) -> dict[str, Any]:
    """Perform comprehensive, non-network heuristic analysis of a decoded QR payload."""
    cleaned = raw_payload.strip()
    content_type, target_url, classification_note = _classify_payload(cleaned)

    NON_URL_INFO_TYPES = {"plain_text", "wifi_config", "contact_card", "phone_number", "email_address"}

    result: dict[str, Any] = {
        "raw_payload": cleaned,
        "content_type": content_type,
        "classification_note": classification_note,
        "normalized_url": target_url if content_type not in NON_URL_INFO_TYPES else None,
        "scheme": None,
        "hostname": None,
        "registrable_domain": None,
        "port": None,
        "path": "",
        "query": "",
        "url_length": len(cleaned),
        "subdomain_count": 0,
        "missing_scheme": bool(
            content_type == "url" and not cleaned.lower().startswith(("http://", "https://", "ftp://"))
        ),
        "parse_error": None,
        "checks": {
            "uses_http": False,
            "uses_https": False,
            "uses_ip_address": False,
            "ip_detail": None,
            "is_url_shortener": False,
            "shortener_domain": None,
            "excessive_subdomains": False,
            "has_userinfo_at": False,
            "has_backslash": "\\" in cleaned,
            "has_double_slash_in_path": False,
            "has_embedded_url": False,
            "non_standard_port": False,
            "has_punycode_or_unicode": False,
            "excessive_hyphens": False,
            "hyphen_count": 0,
            "brand_impersonation": [],
            "typosquat_matches": [],
            "phishing_keywords": [],
            "risky_tld": None,
            "unusual_length": len(cleaned) >= 75,
            "very_long_url": len(cleaned) >= 120,
            "percent_encoded_count": len(PERCENT_ENCODED_RE.findall(cleaned)),
            "has_double_encoding": "%25" in cleaned.lower(),
            "has_null_or_control": bool(re.search(r"[\x00-\x1f\x7f]|%00", cleaned, re.IGNORECASE)),
            "has_encoded_delimiter": any(
                seq in cleaned.lower() for seq in ("%40", "%2f", "%5c")
            ),
            "has_script_payload": bool(
                re.search(r"(?:javascript:|<script|onerror=|onload=|data:text/html)", cleaned, re.IGNORECASE)
            ),
            "excessive_query_params": False,
            "query_param_count": 0,
            "embedded_urls_in_text": EMBEDDED_URL_RE.findall(cleaned) if content_type in NON_URL_INFO_TYPES else [],
        },
    }

    if content_type in NON_URL_INFO_TYPES:
        return result

    if content_type == "non_http_scheme":
        scheme_match = SCHEME_PREFIX_RE.match(cleaned)
        result["scheme"] = scheme_match.group(1).lower() if scheme_match else "unknown"
        return result

    if content_type == "malformed_url":
        result["parse_error"] = classification_note or "Malformed URL structure."
        return result

    # Parse URL safely without network access
    if WHITESPACE_OR_CTRL_RE.search(cleaned):
        result["content_type"] = "malformed_url"
        result["parse_error"] = "URL contains whitespace or control characters."
        return result

    try:
        parsed = urlsplit(target_url)
        # Trigger port validation explicitly
        parsed_port = parsed.port
    except ValueError as exc:
        result["content_type"] = "malformed_url"
        result["parse_error"] = f"Invalid URL syntax: {exc}"
        return result

    hostname = (parsed.hostname or "").lower().strip()
    if not hostname:
        result["content_type"] = "malformed_url"
        result["parse_error"] = "URL is missing a valid destination host."
        return result

    # Validate hostname characters & structure
    if ".." in hostname or hostname.startswith("-") or hostname.endswith("-"):
        result["content_type"] = "malformed_url"
        result["parse_error"] = f"Malformed hostname '{hostname}'."
        return result

    scheme = parsed.scheme.lower()
    result["scheme"] = scheme
    result["hostname"] = hostname
    result["port"] = parsed_port
    result["path"] = parsed.path or ""
    result["query"] = parsed.query or ""

    checks = result["checks"]
    checks["uses_http"] = scheme == "http" or result["missing_scheme"]
    checks["uses_https"] = scheme == "https" and not result["missing_scheme"]

    # IP address check
    is_ip, ip_detail = _is_ip_hostname(hostname)
    checks["uses_ip_address"] = is_ip
    checks["ip_detail"] = ip_detail

    # Domain structure & subdomains
    if not is_ip:
        reg_domain, sub_count = _extract_registrable_domain(hostname)
        result["registrable_domain"] = reg_domain
        result["subdomain_count"] = sub_count
        checks["excessive_subdomains"] = sub_count >= 3

        # Shortener check
        if hostname in URL_SHORTENERS or reg_domain in URL_SHORTENERS:
            checks["is_url_shortener"] = True
            checks["shortener_domain"] = reg_domain

        # TLD check
        tld = hostname.rsplit(".", 1)[-1] if "." in hostname else ""
        if tld in RISKY_TLDS:
            checks["risky_tld"] = f".{tld}"

        # Single-label host without TLD (e.g., http://localhost or http://intranet)
        if "." not in hostname:
            checks["uses_ip_address"] = False
            result["parse_error"] = "Single-label hostname without a public domain suffix."
    else:
        result["registrable_domain"] = hostname
        result["subdomain_count"] = 0

    # Obfuscation & suspicious symbols
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        checks["has_userinfo_at"] = True

    if "//" in (parsed.path or ""):
        checks["has_double_slash_in_path"] = True

    path_and_query = f"{parsed.path}?{parsed.query}"
    if EMBEDDED_URL_RE.search(path_and_query) or EMBEDDED_URL_RE.search(unquote(path_and_query)):
        checks["has_embedded_url"] = True

    if parsed_port is not None and parsed_port not in (80, 443):
        checks["non_standard_port"] = True

    # Punycode or non-ASCII characters in host
    has_non_ascii = any(ord(ch) > 127 for ch in hostname)
    has_punycode = "xn--" in hostname
    if has_non_ascii or has_punycode:
        checks["has_punycode_or_unicode"] = True

    hyphen_count = hostname.count("-")
    checks["hyphen_count"] = hyphen_count
    if hyphen_count >= 3:
        checks["excessive_hyphens"] = True

    # Misleading domain & brand impersonation checks
    userinfo_text = (parsed.username or "").lower()
    if not is_ip:
        reg_dom = result["registrable_domain"] or hostname
        for brand, official_domains in BRAND_OFFICIAL_DOMAINS.items():
            if (brand in hostname or brand in userinfo_text) and (
                reg_dom not in official_domains and hostname not in official_domains
            ):
                checks["brand_impersonation"].append(brand)

        for pattern, brand in TYPOSQUAT_PATTERNS:
            if re.search(pattern, f"{userinfo_text} {hostname}", re.IGNORECASE):
                official = BRAND_OFFICIAL_DOMAINS.get(brand, set())
                if reg_dom not in official:
                    checks["typosquat_matches"].append(brand)

    # Phishing keywords in host or path (include hyphen-separated sub-tokens)
    target_text = f"{userinfo_text} {hostname} {parsed.path}".lower()
    hyphen_tokens = set(re.split(r"[^a-z0-9-]+", target_text))
    plain_tokens = set(re.split(r"[^a-z0-9]+", target_text))
    tokenized = hyphen_tokens | plain_tokens
    matched_keywords = sorted(
        kw for kw in PHISHING_KEYWORDS if kw in tokenized or kw in hostname
    )
    checks["phishing_keywords"] = matched_keywords

    # Query parameters
    if parsed.query:
        param_count = len([p for p in parsed.query.split("&") if p])
        checks["query_param_count"] = param_count
        checks["excessive_query_params"] = param_count >= 6

    return result
