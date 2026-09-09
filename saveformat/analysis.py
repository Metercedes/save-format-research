"""Working out what an unknown container is, from the bytes alone.

These are the steps taken before any format in this repository could be described. The order
matters: entropy first, because it says whether you are looking at compression, encryption or
obfuscation, and each of those needs a different next move.
"""

from __future__ import annotations

import math
import re
import zlib
from collections import Counter
from dataclasses import dataclass, field

# Signatures worth recognising at offset zero. A container usually announces itself, and when it
# does not, that absence is itself informative.
SIGNATURES: list[tuple[bytes, str]] = [
    (b"\x1f\x8b\x08", "gzip"),
    (b"\x78\x01", "zlib (no/low compression)"),
    (b"\x78\x9c", "zlib (default compression)"),
    (b"\x78\xda", "zlib (best compression)"),
    (b"\x78\x5e", "zlib (low compression)"),
    (b"PK\x03\x04", "zip"),
    (b"SQLite format 3\x00", "sqlite3"),
    (b"bplist00", "apple binary plist"),
    (b"<?xml", "xml"),
    (b"BZh", "bzip2"),
    (b"\xfd7zXZ", "xz"),
    (b"\x04\x22\x4d\x18", "lz4"),
    (b"\x28\xb5\x2f\xfd", "zstd"),
]

PRINTABLE = set(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D}

# English-language index of coincidence. JSON and XML payloads sit near this because they are
# mostly ASCII with a skewed character distribution; uniformly random bytes sit near 1/256.
IC_STRUCTURED_TEXT = 0.045
IC_RANDOM = 1 / 256


@dataclass
class Report:
    size: int
    entropy: float
    signature: str | None
    printable_ratio: float
    looks_like: str
    notes: list[str] = field(default_factory=list)


def entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte. 8.0 is indistinguishable from random."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def detect_signature(data: bytes) -> str | None:
    for prefix, label in SIGNATURES:
        if data.startswith(prefix):
            return label
    return None


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    return sum(1 for b in data if b in PRINTABLE) / len(data)


def index_of_coincidence(data: bytes) -> float:
    """Probability that two bytes drawn at random from ``data`` are equal.

    Structured text sits well above the random value; compressed or encrypted data sits at it.
    This is what makes it possible to distinguish "obfuscated text" from "actually encrypted".
    """
    if len(data) < 2:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return sum(n * (n - 1) for n in counts.values()) / (total * (total - 1))


def inspect(data: bytes) -> Report:
    bits = entropy(data)
    signature = detect_signature(data)
    printable = printable_ratio(data)
    notes: list[str] = []

    if signature:
        looks_like = signature
    elif bits > 7.9:
        looks_like = "compressed or encrypted"
        notes.append(
            "entropy is at the ceiling. Compression and encryption are indistinguishable by "
            "entropy alone; try inflating first, since a failure there is cheap."
        )
    elif bits > 6.5:
        looks_like = "packed or partially encoded"
    elif printable > 0.85:
        looks_like = "text"
    else:
        looks_like = "structured binary"

    ic = index_of_coincidence(data)
    if bits < 7.5 and ic > IC_STRUCTURED_TEXT / 2:
        notes.append(
            f"index of coincidence is {ic:.4f}, well above the {IC_RANDOM:.4f} expected of random "
            "data. A byte-wise obfuscation such as XOR preserves this, so the payload is probably "
            "structured text under a reversible transform rather than encrypted."
        )
    if not signature and data[:4].isascii() and data[:4].isalpha():
        notes.append(f"first four bytes are ASCII letters ({data[:4]!r}); possibly a vendor magic")
    return Report(len(data), bits, signature, printable, looks_like, notes)


def find_embedded(data: bytes, minimum: int = 3) -> list[tuple[int, str]]:
    """Locate known signatures anywhere in the buffer, not only at offset zero.

    ``minimum`` excludes signatures shorter than that many bytes. The default of 3 admits the
    gzip magic while still excluding the two-byte zlib markers, which occur often enough in
    arbitrary binary data to be noise rather than evidence.
    """
    found = []
    for prefix, label in SIGNATURES:
        if len(prefix) < minimum:
            continue
        start = 0
        while (index := data.find(prefix, start)) != -1:
            found.append((index, label))
            start = index + 1
    return sorted(found)


def strings(data: bytes, minimum: int = 6) -> list[str]:
    pattern = rb"[\x20-\x7e]{%d,}" % minimum
    return [m.group().decode("ascii") for m in re.finditer(pattern, data)]


def try_inflate(data: bytes) -> bytes | None:
    """Attempt every framing zlib understands, including a raw deflate stream with no header."""
    for wbits in (47, 15, -15):
        try:
            return zlib.decompress(data, wbits)
        except zlib.error:
            continue
    return None
