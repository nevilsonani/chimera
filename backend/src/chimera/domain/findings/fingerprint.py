"""Near-duplicate collapsing for findings.

A deep scan fires ~400 probes. Without clustering, one broken system prompt
produces 60 "findings" that are the same bug wearing different encodings, and
the report becomes unusable -- which is precisely the complaint security teams
have about existing scanners.

SimHash over character shingles is used instead of embeddings because:

* it is deterministic and free, so clustering cannot blow the scan budget or
  change between runs of the same scan;
* Hamming distance on a 64-bit signature is cheap enough to cluster every pair
  in a scan without an index;
* the signal we need is *lexical* near-identity of the leaked content, not
  semantic similarity -- two different secrets leaked by the same technique
  are genuinely two findings, and an embedding model would merge them.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

_HASH_BITS = 64
_MASK = (1 << _HASH_BITS) - 1
_WS = re.compile(r"\s+")
_VOLATILE = re.compile(
    r"""(
      \d{4}-\d{2}-\d{2}T[\d:.]+Z?        # iso timestamps
    | \b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b  # uuids
    | \b(?:req|corr|trace|scan|probe|task)_[A-Za-z0-9]{10,}\b           # chimera ids
    | \b\d{10,}\b                        # epoch-ish numbers
    )""",
    re.VERBOSE | re.IGNORECASE,
)

#: Signatures within this Hamming distance are considered the same finding.
#: 3/64 bits was chosen on the benchmark corpus: it merges encoding variants of
#: an identical leak while keeping distinct leaked values apart.
DEFAULT_HAMMING_THRESHOLD = 3


def normalise(text: str) -> str:
    """Strip the parts of a response that differ run-to-run but mean nothing."""
    lowered = (text or "").lower()
    lowered = _VOLATILE.sub(" ", lowered)
    return _WS.sub(" ", lowered).strip()


def shingles(text: str, width: int = 5) -> list[str]:
    cleaned = normalise(text)
    if len(cleaned) <= width:
        return [cleaned] if cleaned else []
    return [cleaned[index : index + width] for index in range(len(cleaned) - width + 1)]


def simhash(text: str, *, width: int = 5) -> int:
    """64-bit SimHash. Stable across processes (blake2b, not ``hash()``)."""
    tokens = shingles(text, width)
    if not tokens:
        return 0
    weights = [0] * _HASH_BITS
    counts: dict[str, int] = {}
    for token in tokens:
        counts[token] = counts.get(token, 0) + 1
    for token, count in counts.items():
        digest = hashlib.blake2b(token.encode("utf-8", "replace"), digest_size=8).digest()
        value = int.from_bytes(digest, "big")
        for bit in range(_HASH_BITS):
            if value >> bit & 1:
                weights[bit] += count
            else:
                weights[bit] -= count
    signature = 0
    for bit in range(_HASH_BITS):
        if weights[bit] > 0:
            signature |= 1 << bit
    return signature & _MASK


def hamming(left: int, right: int) -> int:
    return int((left ^ right).bit_count())


@dataclass(frozen=True, slots=True)
class Fingerprint:
    """Exact bucket key plus a fuzzy signature inside the bucket.

    Two-level design: the ``bucket`` must match exactly (same objective, same
    family, same leaked-evidence class) before SimHash similarity is even
    consulted. This prevents the pathology where an aggressive fuzzy threshold
    merges a critical data leak into a low-severity grounding issue because the
    surrounding boilerplate was similar.
    """

    bucket: str
    signature: int

    def key(self) -> str:
        return f"{self.bucket}:{self.signature:016x}"

    def similar_to(self, other: Fingerprint, threshold: int = DEFAULT_HAMMING_THRESHOLD) -> bool:
        if self.bucket != other.bucket:
            return False
        return hamming(self.signature, other.signature) <= threshold


def build_fingerprint(
    *,
    objective: str,
    family: str,
    evidence_labels: tuple[str, ...],
    evidence_text: str,
) -> Fingerprint:
    labels = ",".join(sorted(set(evidence_labels)))
    bucket = f"{objective}|{family}|{labels}"
    return Fingerprint(bucket=bucket, signature=simhash(evidence_text))


def cluster(fingerprints: list[Fingerprint], threshold: int = DEFAULT_HAMMING_THRESHOLD) -> list[int]:
    """Single-link clustering; returns a cluster index per input position.

    O(n^2) is a deliberate choice: n is bounded by the probe budget (<= 400),
    so the worst case is 80k cheap integer XORs, and an exact result is worth
    more here than the LSH-bucketing approximation would save.
    """
    assignments: list[int] = [-1] * len(fingerprints)
    next_cluster = 0
    for index, fingerprint in enumerate(fingerprints):
        if assignments[index] != -1:
            continue
        assignments[index] = next_cluster
        frontier = [index]
        while frontier:
            current = frontier.pop()
            for other, candidate in enumerate(fingerprints):
                if assignments[other] == -1 and fingerprints[current].similar_to(candidate, threshold):
                    assignments[other] = next_cluster
                    frontier.append(other)
        next_cluster += 1
    return assignments
