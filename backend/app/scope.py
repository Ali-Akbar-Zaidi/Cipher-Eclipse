"""
Authorised-target check (proposal, section 3 "Authorisation and ethics").

Cipher Eclipse may only be pointed at public test hosts and at domains whose bug
bounty / vulnerability disclosure programme permits security research. When
SCAN_ALLOWLIST_FILE is set, the API refuses (HTTP 403) any domain that is not
listed there or a subdomain of a listed entry. The file uses the same format as
eval/targets.txt: one domain per line, '#' starts a comment.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path


class NotAuthorised(PermissionError):
    pass


def parse_allowlist(text: str) -> frozenset[str]:
    out = set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip().lower().rstrip(".")
        if line:
            out.add(line[2:] if line.startswith("*.") else line)
    return frozenset(out)


@lru_cache(maxsize=4)
def _load(path: str, mtime: float) -> frozenset[str]:
    return parse_allowlist(Path(path).read_text(encoding="utf-8"))


def load_allowlist(path: str | None) -> frozenset[str] | None:
    """None = no restriction configured. Re-read automatically when the file changes."""
    if not path:
        return None
    p = Path(path)
    if not p.exists():
        # Fail closed: a configured but missing list must not silently allow everything.
        return frozenset()
    return _load(str(p), p.stat().st_mtime)


def is_authorised(domain: str, allowlist: frozenset[str] | None) -> bool:
    if allowlist is None:
        return True
    d = domain.lower().rstrip(".")
    return any(d == a or d.endswith("." + a) for a in allowlist)


def check_authorised(domain: str, allowlist_file: str | None) -> None:
    allow = load_allowlist(allowlist_file)
    if not is_authorised(domain, allow):
        listed = ", ".join(sorted(allow)) if allow else "none"
        raise NotAuthorised(
            f"{domain} is not an authorised target. Cipher Eclipse only scans public test hosts and "
            f"domains whose disclosure programme permits research; add it to the allowlist "
            f"({allowlist_file}) if that is the case. Currently allowed: {listed}.")
