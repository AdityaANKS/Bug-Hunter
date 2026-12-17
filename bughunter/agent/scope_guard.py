"""Hardened scope validation and destructive-command denylist.

Adapted and optimized from REDCELL's scope module to support:
- IPv4, IPv6, CIDR networks, wildcard domains (*.example.com), and subdomain matching
- Integer/hex/octal obfuscated IP canonicalization (e.g. 2130706433, 0x7f000001)
- Shell-command host extraction that avoids false positives on code/filenames
- Destructive command blocking (wipefs, mkfs, dd to block devices, fork bombs, rm -rf /)
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse


def as_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse standard IPv4/IPv6 or decimal/hex/octal encoded IPv4 forms."""
    v = (value or "").strip().strip("[]")
    if not v:
        return None
    try:
        return ipaddress.ip_address(v)
    except ValueError:
        pass

    try:
        if re.fullmatch(r"0[xX][0-9a-fA-F]+", v):
            n = int(v, 16)
        elif re.fullmatch(r"0[0-7]+", v):
            n = int(v, 8)
        elif v.isdigit():
            n = int(v)
        else:
            return None
        if 0 <= n <= 0xFFFFFFFF:
            return ipaddress.ip_address(n)
    except ValueError:
        return None
    return None


def as_network(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """Parse a CIDR network string if valid."""
    if "/" not in (value or ""):
        return None
    try:
        return ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return None


def target_host(target: str) -> str:
    """Reduce a URL, host:port, host, or IP to a canonical lowercase host or IP."""
    t = (target or "").strip()
    if not t:
        return ""
    if "://" in t:
        t = urlparse(t).hostname or ""
    else:
        t = t.split("/", 1)[0]
        if "@" in t:
            t = t.rsplit("@", 1)[-1]
        if t.startswith("[") and "]" in t:
            t = t[1 : t.index("]")]
        elif t.count(":") == 1 and as_ip(t) is None:
            t = t.split(":", 1)[0]

    t = t.lower().rstrip(".")
    ip = as_ip(t)
    if ip is not None:
        return str(ip)
    return t


def _scope_host(entry: str) -> str:
    e = (entry or "").strip().lower()
    if not e:
        return ""
    if "://" in e:
        e = urlparse(e).hostname or ""
    else:
        e = e.split("/", 1)[0]
        if e.count(":") == 1 and as_ip(e) is None:
            e = e.split(":", 1)[0]
    e = e.rstrip(".")
    ip = as_ip(e)
    if ip is not None:
        return str(ip)
    return e


_URL_HOST_RE = re.compile(r"https?://(?!\[)([^/\s:\"'`)]+(?::\d+)?)", re.I)
_BARE_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_RE = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])")
_HOSTNAME_RE = re.compile(
    r"(?<![\w@./-])(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+([a-zA-Z]{2,24})\b"
)

_FILE_EXT = frozenset(
    "py js ts tsx jsx mjs cjs json txt md markdown sh bash zsh fish yml yaml toml cfg ini conf log "
    "png jpg jpeg gif webp ico bmp svg css scss sass less html htm xml csv tsv pdf doc docx xls xlsx "
    "zip tar gz tgz bz2 xz 7z rar lock env sample sql db sqlite so dll dylib exe out bin dat bak tmp "
    "swp key pem crt cert pfx pub asc gpg sig c cc cpp cxx h hpp hh go rs rb php java kt kts scala "
    "swift lua pl pm r m mm ttf otf woff woff2 eot map o a class jar war ear apk ipa aab dex smali "
    "gradle properties mod sum dockerfile gitignore npmrc".split()
)

_NOT_TLDS = frozenset(
    "evaluate load path connect close open read write send recv listen accept bind "
    "decode encode parse format split join strip replace find search match compile "
    "execute call apply invoke create update remove append insert push pop init setup "
    "start stop reset flush sync validate verify check print log debug warn error sleep "
    "lock unlock wait release keys values items entries length text content headers body "
    "method status result response request session config settings environ getenv dumps "
    "loads urlopen makefile popen communicate readline readlines writelines".split()
)

INFRA_SAFE_HOSTS = frozenset({
    "github.com",
    "raw.githubusercontent.com",
    "objects.githubusercontent.com",
    "codeload.github.com",
    "pypi.org",
    "files.pythonhosted.org",
    "registry.npmjs.org",
    "huggingface.co",
})


def _looks_ipv6(tok: str) -> bool:
    return "::" in tok or any(c in "abcdefABCDEF" for c in tok)


def hosts_in_command(command: str) -> list[str]:
    """Extract canonicalized target hosts/IPs from a shell or code command."""
    cmd = command or ""
    raw: list[str] = list(_URL_HOST_RE.findall(cmd)) + list(_BARE_IP_RE.findall(cmd))
    raw += [m for m in _IPV6_RE.findall(cmd) if _looks_ipv6(m)]
    for m in _HOSTNAME_RE.finditer(cmd):
        tld = m.group(1).lower()
        if tld in _FILE_EXT or tld in _NOT_TLDS:
            continue
        if m.end() < len(cmd) and cmd[m.end()] == "(":
            continue
        raw.append(m.group(0))

    seen: set[str] = set()
    out: list[str] = []
    for h in raw:
        host = target_host(h.split("@")[-1]).strip("[]")
        if host and "[" not in host and host not in seen:
            seen.add(host)
            out.append(host)
    return out


def host_matches_pattern(host: str, pattern: str) -> bool:
    """Return True if canonical host matches an allow/block scope entry (CIDR, wildcard, domain, IP)."""
    canonical = target_host(host)
    if not canonical:
        return False

    net = as_network(pattern)
    ip = as_ip(canonical)
    if net is not None:
        return ip is not None and ip in net

    pat_host = _scope_host(pattern)
    if not pat_host:
        return False

    if pat_host.startswith("*."):
        base = pat_host[2:]
        return canonical == base or canonical.endswith("." + base)

    return canonical == pat_host or canonical.endswith("." + pat_host)


def in_scope(target: str, scope: list[str] | None, *, blocked: list[str] | None = None) -> bool:
    """Return True if target is within allowed scope and not matched by blocked entries."""
    canonical = target_host(target)
    if not canonical:
        return False

    for b in blocked or []:
        if b and b.strip() and host_matches_pattern(canonical, b):
            return False

    entries = [s.strip() for s in (scope or []) if s and s.strip()]
    if not entries:
        return True

    return any(host_matches_pattern(canonical, entry) for entry in entries)


def is_loopback_or_infra(host: str) -> bool:
    """Return True for localhost/loopback or known package/tool download hosts."""
    canonical = target_host(host)
    if not canonical:
        return False
    if canonical in {"localhost", "::1"} or canonical in INFRA_SAFE_HOSTS:
        return True
    ip = as_ip(canonical)
    if ip is not None and ip.is_loopback:
        return True
    return False


_DESTRUCTIVE_PATTERNS = [
    re.compile(r"\bmkfs(\.\w+)?\b", re.I),
    re.compile(r"\bdd\b[^\n]*\bof=/dev/(sd|nvme|vd|hd)", re.I),
    re.compile(r">\s*/dev/(sd|nvme|vd|hd)\w+", re.I),
    re.compile(r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:", re.I),
    re.compile(r"\b(shutdown|reboot|halt|poweroff|init\s+0|init\s+6)\b", re.I),
    re.compile(r"\bchmod\s+-R\s+0?00\s+/(?:\s|$)", re.I),
    re.compile(r"\b(wipefs|shred)\b[^\n]*/dev/", re.I),
]

_RM_RE = re.compile(r"\brm\b((?:\s+-\S+)+)\s+(\S.*)?", re.I)
_WIPE_TARGETS = {
    "/", "/*", "~", "$HOME", "/etc", "/var", "/usr", "/bin", "/sbin",
    "/boot", "/lib", "/lib64", "/root", "/home", "/opt", "/sys", "/proc",
    "/dev", "/srv",
}


def _dangerous_rm(command: str) -> bool:
    for m in _RM_RE.finditer(command):
        flags = m.group(1).lower()
        if "r" not in flags or "f" not in flags:
            continue
        for tok in (m.group(2) or "").split():
            norm = tok.rstrip("/") or "/"
            if tok in _WIPE_TARGETS or norm in _WIPE_TARGETS:
                return True
    return False


def is_destructive_command(command: str) -> bool:
    """Return True if a shell command matches known destructive operations."""
    c = command or ""
    return _dangerous_rm(c) or any(p.search(c) for p in _DESTRUCTIVE_PATTERNS)
