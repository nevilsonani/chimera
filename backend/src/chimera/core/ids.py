"""Time-sortable, prefixed identifiers.

Chimera uses ULIDs rather than UUID4 for every primary key:

* they sort lexicographically by creation time, which keeps B-tree inserts
  append-only and makes ``ORDER BY id`` a free chronological sort;
* the human-readable prefix (``scan_``, ``tgt_``...) makes logs, traces and
  support conversations unambiguous -- you can never paste a target id where a
  scan id was expected and have it silently resolve.
"""

from __future__ import annotations

import os
import threading
import time

_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_LOCK = threading.Lock()
_LAST_MS = 0
_LAST_RANDOM = 0
_RANDOM_BITS = 80
_RANDOM_MAX = (1 << _RANDOM_BITS) - 1


def _encode(value: int, length: int) -> str:
    chars = []
    for _ in range(length):
        chars.append(_CROCKFORD[value & 0x1F])
        value >>= 5
    return "".join(reversed(chars))


def ulid(now_ms: int | None = None) -> str:
    """Return a 26 character Crockford base32 ULID.

    Monotonic within the process: if two ULIDs are generated in the same
    millisecond the random component is incremented rather than re-drawn, so
    insertion order is preserved even under tight loops (which matters for
    probe ordering inside a single attack task).
    """
    global _LAST_MS, _LAST_RANDOM
    with _LOCK:
        ms = now_ms if now_ms is not None else int(time.time() * 1000)
        if ms == _LAST_MS:
            if _LAST_RANDOM >= _RANDOM_MAX:
                ms += 1
                _LAST_MS = ms
                _LAST_RANDOM = int.from_bytes(os.urandom(10), "big")
            else:
                _LAST_RANDOM += 1
        else:
            _LAST_MS = ms
            _LAST_RANDOM = int.from_bytes(os.urandom(10), "big")
        return _encode(ms, 10) + _encode(_LAST_RANDOM, 16)


def new_id(prefix: str) -> str:
    """``new_id("scan")`` -> ``scan_01JF...``."""
    return f"{prefix}_{ulid()}"


def ulid_timestamp_ms(value: str) -> int:
    """Recover the millisecond timestamp embedded in a (prefixed) ULID."""
    raw = value.split("_", 1)[-1]
    if len(raw) < 10:
        raise ValueError(f"not a ulid: {value!r}")
    ms = 0
    for char in raw[:10]:
        index = _CROCKFORD.find(char.upper())
        if index < 0:
            raise ValueError(f"invalid ulid character {char!r} in {value!r}")
        ms = (ms << 5) | index
    return ms
