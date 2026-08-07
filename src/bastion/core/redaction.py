"""Secret redaction - a belt-and-braces safety net.

Bastion never reads a Secret's ``data`` or ``stringData`` in the first place:
the parsers take names and types and nothing else, which is the real guarantee.
This module exists so that guarantee is also enforced at the point of output,
because "we never put it in" is a claim, and a report that scrubs anything
secret-shaped on the way out is a check.
"""

from __future__ import annotations

import re

REDACTED = "[REDACTED]"

#: Keys whose values are never safe to print.
SENSITIVE_KEYS = frozenset(
    {
        "data",
        "stringData",
        "password",
        "passwd",
        "token",
        "secret",
        "key",
        "privateKey",
        "clientSecret",
        "apiKey",
    }
)

#: A long unbroken base64 run is what a Secret value looks like. The boundary
#: assertions exclude only base64 body characters, deliberately NOT ``=`` — a
#: value written ``token=QWxhZGRpbjo...`` uses ``=`` as a separator, and the blob
#: after it must still be redacted. The character class has no overlapping
#: alternation, so this is linear-time (no ReDoS).
_BASE64_BLOB = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/])")

#: JWTs, which is what a ServiceAccount token looks like.
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}")


def redact_text(text: str) -> str:
    """Replace anything that looks like a credential with ``[REDACTED]``."""
    text = _JWT.sub(REDACTED, text)
    return _BASE64_BLOB.sub(REDACTED, text)


#: Maximum nesting redaction will descend into. Bastion's own report documents
#: are shallow (well under 10 levels); a structure deeper than this is not a
#: report Bastion built, and refusing to recurse further is safer than risking a
#: stack overflow inside a security-critical function. Anything below the cap is
#: replaced wholesale, so nothing sensitive can leak past it.
_MAX_REDACT_DEPTH = 64


def redact_value(value: object, _depth: int = 0) -> object:
    """Recursively redact strings inside a JSON-shaped structure.

    Depth-bounded: a document nested past :data:`_MAX_REDACT_DEPTH` has its tail
    replaced with ``[REDACTED]`` rather than recursed into. Redaction runs on
    every emitted report, so it must never be the thing that crashes on hostile
    input.
    """
    if _depth >= _MAX_REDACT_DEPTH:
        return REDACTED
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {
            k: (REDACTED if k in SENSITIVE_KEYS else redact_value(v, _depth + 1))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact_value(v, _depth + 1) for v in value]
    return value
