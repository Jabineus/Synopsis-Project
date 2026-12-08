"""Deterministic regex-based IOC extraction.

Handles defanged indicators (hxxp, [.], (.), [dot], [@], [:]) by refanging the
text first. Results are deduplicated and lightly filtered for common false
positives (version numbers, private IPs are kept but flagged, filename-like
"domains", etc.).
"""

from __future__ import annotations

import ipaddress
import re

from .models import IOC, IOCType

# --- Refanging -------------------------------------------------------------
_REFANG_RULES = [
    (re.compile(r"\bhxxp(s?)\b", re.I), r"http\1"),
    (re.compile(r"\bfxp\b", re.I), "ftp"),
    (re.compile(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}"), "."),
    (re.compile(r"\[\s*dot\s*\]|\(\s*dot\s*\)", re.I), "."),
    (re.compile(r"\[\s*@\s*\]|\[\s*at\s*\]|\(\s*at\s*\)", re.I), "@"),
    (re.compile(r"\[\s*:\s*\]"), ":"),
    (re.compile(r"\[\s*/\s*\]"), "/"),
]


def refang(text: str) -> str:
    for pattern, repl in _REFANG_RULES:
        text = pattern.sub(repl, text)
    return text


# --- Patterns --------------------------------------------------------------
# Common TLDs only, to keep "file.exe" / "config.json" out of the domain list.
_TLDS = (
    "com|net|org|info|biz|io|co|ru|cn|su|top|xyz|online|site|club|live|me|cc|tk|pw|ws|"
    "uk|de|fr|nl|eu|us|in|br|jp|kr|ir|kp|ua|by|kz|ca|au|it|es|pl|ch|se|no|fi|tv|app|dev|"
    "cloud|tech|store|shop|link|click|icu|vip|gov|edu|mil|int|onion|ga|ml|cf|gq|ly|to|sh|"
    "ai|pro|space|website|host|services|support|digital|network|zone|world|today|news"
)
URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`)\]]+", re.I)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b")
DOMAIN_RE = re.compile(rf"\b(?:[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?\.)+(?:{_TLDS})\b", re.I)
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
IPV6_RE = re.compile(r"(?<![:\w])(?:[0-9a-f]{1,4}:){2,7}(?::|[0-9a-f]{1,4})(?![:\w])", re.I)
SHA256_RE = re.compile(r"\b[a-f0-9]{64}\b", re.I)
SHA1_RE = re.compile(r"\b[a-f0-9]{40}\b", re.I)
MD5_RE = re.compile(r"\b[a-f0-9]{32}\b", re.I)
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
REGISTRY_RE = re.compile(
    r"\b(?:HKLM|HKCU|HKCR|HKU|HKCC|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS)"
    r"\\[^\s\"'`,;]+(?:\\[^\s\"'`,;]+)*",
    re.I,
)
WIN_PATH_RE = re.compile(r"(?:\b[A-Za-z]:|%[A-Za-z_]+%)\\(?:[^\\/:*?\"<>|\r\n\s]+\\)*[^\\/:*?\"<>|\r\n\s]+", re.I)
UNIX_PATH_RE = re.compile(r"(?<![\w/])/(?:tmp|etc|var|usr|opt|home|root|dev/shm|bin|sbin|lib)(?:/[\w.\-]+)+")
_SUSPICIOUS_EXT = "exe|dll|ps1|bat|cmd|vbs|js|jse|hta|lnk|scr|msi|iso|img|zip|rar|7z|docm|xlsm|sys|elf|sh|py|jar"
FILENAME_RE = re.compile(rf"(?<![\\/\w.-])[\w-][\w.-]*\.(?:{_SUSPICIOUS_EXT})\b", re.I)

_INTERNAL_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]
_TRAILING_PUNCT = ".,;:!?)]}>'\""


def _clean(value: str) -> str:
    return value.rstrip(_TRAILING_PUNCT)


def _valid_ipv4(value: str, text: str, start: int) -> bool:
    # Reject version-number-like contexts e.g. "version 1.2.3.4" or "v10.0.0.1"
    prefix = text[max(0, start - 9) : start].lower()
    if re.search(r"(version|ver\.?|v)\s*$", prefix):
        return False
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return True


def _valid_ipv6(value: str) -> bool:
    try:
        ipaddress.IPv6Address(value)
    except ValueError:
        return False
    return value.count(":") >= 2


def extract_iocs(text: str) -> list[IOC]:
    """Extract IOCs from free text. Returns a deduplicated list ordered by type."""
    text = refang(text)
    found: dict[tuple[IOCType, str], IOC] = {}

    def add(ioc_type: IOCType, value: str, context: str = "") -> None:
        value = _clean(value.strip())
        if ioc_type == IOCType.file_path:
            value = value.rstrip("\\/")
        if not value:
            return
        key_val = value.lower() if ioc_type not in {IOCType.file_path, IOCType.registry_key, IOCType.url} else value
        key = (ioc_type, key_val)
        if key not in found:
            found[key] = IOC(type=ioc_type, value=value, context=context, sources=["regex"])

    url_spans: list[tuple[int, int]] = []
    for m in URL_RE.finditer(text):
        add(IOCType.url, m.group())
        url_spans.append(m.span())

    for m in EMAIL_RE.finditer(text):
        add(IOCType.email, m.group())

    for m in CVE_RE.finditer(text):
        add(IOCType.cve, m.group().upper())

    # Hashes: longest first, so a SHA256 isn't also reported as MD5 fragments (\b prevents that anyway)
    for regex, t in ((SHA256_RE, IOCType.sha256), (SHA1_RE, IOCType.sha1), (MD5_RE, IOCType.md5)):
        for m in regex.finditer(text):
            add(t, m.group().lower())

    for m in IPV4_RE.finditer(text):
        if _valid_ipv4(m.group(), text, m.start()):
            ip = ipaddress.IPv4Address(m.group())
            internal = any(ip in net for net in _INTERNAL_NETS)
            add(IOCType.ipv4, m.group(), "internal (RFC1918/loopback) address" if internal else "")

    for m in IPV6_RE.finditer(text):
        if _valid_ipv6(m.group()):
            add(IOCType.ipv6, m.group())

    for m in REGISTRY_RE.finditer(text):
        add(IOCType.registry_key, m.group())

    path_spans: list[tuple[int, int]] = []
    for regex in (WIN_PATH_RE, UNIX_PATH_RE):
        for m in regex.finditer(text):
            add(IOCType.file_path, m.group())
            path_spans.append(m.span())

    def inside(spans, start, end):
        return any(s <= start and end <= e for s, e in spans)

    for m in FILENAME_RE.finditer(text):
        if not inside(path_spans, m.start(), m.end()) and not inside(url_spans, m.start(), m.end()):
            add(IOCType.file_name, m.group())

    for m in DOMAIN_RE.finditer(text):
        # Skip domains that are just part of a URL or email we already captured
        if inside(url_spans, m.start(), m.end()):
            continue
        if m.start() > 0 and text[m.start() - 1] == "@":
            continue
        add(IOCType.domain, m.group().lower())

    # Also record the hostnames of URLs as domains (useful for DNS/proxy hunting)
    for ioc in list(found.values()):
        if ioc.type == IOCType.url:
            host = re.sub(r"^[a-z]+://", "", ioc.value, flags=re.I).split("/")[0].split(":")[0].lower()
            if IPV4_RE.fullmatch(host):
                add(IOCType.ipv4, host)
            elif DOMAIN_RE.fullmatch(host):
                add(IOCType.domain, host)

    order = list(IOCType)
    return sorted(found.values(), key=lambda i: (order.index(i.type), i.value.lower()))
