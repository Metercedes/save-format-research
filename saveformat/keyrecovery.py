"""Recovering a repeating-key XOR from ciphertext.

This is the technique worth knowing from the whole corpus, because it generalises well beyond save
files: the same reasoning recovers the key from XOR-obfuscated configuration blobs and from the
single-byte or short-key encoding that packed malware uses around its strings.

It works in two stages. Key *length* comes from the index of coincidence, which survives XOR
because XOR is a permutation of the byte alphabet: bytes at positions sharing a key index are
encoded with the same byte, so slicing the ciphertext by a candidate length and measuring how
non-uniform each slice is reveals the true length as a spike. Key *bytes* then come from each slice
independently, either by frequency analysis against an expected plaintext distribution or, far more
cheaply, from a few bytes of known plaintext.
"""

from __future__ import annotations

from dataclasses import dataclass

from saveformat.analysis import index_of_coincidence

# Byte frequencies of compact JSON, which is what most of these payloads turn out to be.
JSON_PROFILE: dict[int, float] = {
    ord('"'): 0.150,
    ord(","): 0.070,
    ord(":"): 0.065,
    ord("e"): 0.045,
    ord("a"): 0.040,
    ord("t"): 0.035,
    ord("o"): 0.033,
    ord("i"): 0.033,
    ord("n"): 0.032,
    ord("s"): 0.030,
    ord("r"): 0.028,
    ord("l"): 0.025,
    ord("0"): 0.024,
    ord("1"): 0.022,
    ord("c"): 0.018,
    ord("u"): 0.017,
    ord("d"): 0.016,
    ord("{"): 0.012,
    ord("}"): 0.012,
    ord("_"): 0.012,
    ord("["): 0.010,
    ord("]"): 0.010,
    ord("m"): 0.010,
    ord("p"): 0.010,
    ord("2"): 0.010,
    ord("g"): 0.009,
    ord("y"): 0.008,
    ord("h"): 0.008,
    ord("S"): 0.007,
    ord("v"): 0.007,
    ord(" "): 0.006,
    ord("f"): 0.006,
    ord("b"): 0.006,
    ord("3"): 0.006,
    ord("k"): 0.005,
}


@dataclass
class LengthCandidate:
    length: int
    score: float

    def __repr__(self) -> str:
        return f"LengthCandidate(length={self.length}, score={self.score:.4f})"


def guess_key_length(ciphertext: bytes, maximum: int = 40) -> list[LengthCandidate]:
    """Rank candidate key lengths by the mean index of coincidence of their slices.

    A multiple of the true length also scores highly, since every slice is then still
    single-byte-encoded. The smallest length among the leaders is normally the real one, which is
    why the full ranking is returned rather than a single answer.
    """
    # The index of coincidence is meaningless on a handful of bytes, so refuse rather than
    # produce a confident number from nothing.
    if len(ciphertext) < 32:
        return []

    candidates = []
    for length in range(1, min(maximum, len(ciphertext) // 2) + 1):
        slices = [ciphertext[offset::length] for offset in range(length)]
        usable = [s for s in slices if len(s) > 1]
        if not usable:
            continue
        candidates.append(
            LengthCandidate(length, sum(map(index_of_coincidence, usable)) / len(usable))
        )
    return sorted(candidates, key=lambda c: c.score, reverse=True)


def _score_byte(slice_bytes: bytes, key_byte: int, profile: dict[int, float]) -> float:
    return sum(profile.get(b ^ key_byte, 0.0) for b in slice_bytes)


def recover_key(ciphertext: bytes, length: int, profile: dict[int, float] | None = None) -> bytes:
    """Recover the key of a known length by scoring each slice against a plaintext profile."""
    profile = profile or JSON_PROFILE
    key = bytearray()
    for offset in range(length):
        slice_bytes = ciphertext[offset::length]
        best = max(range(256), key=lambda k: _score_byte(slice_bytes, k, profile))
        key.append(best)
    return bytes(key)


def reduce_period(key: bytes) -> bytes:
    """Return the shortest key that repeats to produce ``key``.

    Slice statistics favour multiples of the true length, because at any multiple every slice is
    still encoded with a single byte. A key recovered at twice the real length is simply the real
    key written twice, and decrypts correctly, but reporting it is reporting the wrong answer.
    """
    for period in range(1, len(key)):
        if len(key) % period == 0 and key == key[:period] * (len(key) // period):
            return key[:period]
    return key


def recover_key_from_known_plaintext(ciphertext: bytes, known: bytes, offset: int = 0) -> bytes:
    """Derive key bytes directly where the plaintext is known.

    Almost every container in this corpus wraps compressed data, so the first bytes of the
    plaintext are a gzip or zlib header. That is enough known plaintext to read the key straight
    off, and it is always worth trying before any statistical approach.
    """
    if offset + len(known) > len(ciphertext):
        raise ValueError("known plaintext extends past the end of the ciphertext")
    window = ciphertext[offset : offset + len(known)]
    return bytes(c ^ p for c, p in zip(window, known, strict=True))


# Mean profile score per byte. A correct decode of a JSON payload scores around 0.05; a wrong key
# scores below 0.015. The gap is wide enough that a single threshold separates them reliably.
PLAUSIBILITY_THRESHOLD = 0.025

# Mean per-slice index of coincidence at the winning length. Measured across the material this is
# used on: a genuine repeating-key XOR over structured text peaks around 0.06-0.08, compressed
# data reaches at most about 0.026 even when highly repetitive, and random bytes sit near 0.004.
# Below this floor the input is not a byte-wise transform of structured text, whatever the slice
# statistics happen to favour, and reporting a key would be reporting noise.
IC_PLAINTEXT_FLOOR = 0.035


def plaintext_score(data: bytes, profile: dict[int, float] | None = None) -> float:
    """Mean expected-frequency weight per byte. Higher means more like the expected plaintext."""
    profile = profile or JSON_PROFILE
    if not data:
        return 0.0
    return sum(profile.get(b, 0.0) for b in data) / len(data)


def looks_like_repeating_xor(
    ciphertext: bytes, key: bytes, profile: dict[int, float] | None = None
) -> bool:
    """Does applying this key actually produce something resembling the expected plaintext?

    A printable-character ratio is useless here, which is worth stating because it is the obvious
    first idea: XOR of ASCII against an ASCII key yields ASCII, so a completely wrong key still
    decodes to 100% printable output. Scoring against an expected byte-frequency profile does
    separate the two.
    """
    decoded = bytes(b ^ key[i % len(key)] for i, b in enumerate(ciphertext[:2048]))
    if not decoded:
        return False
    # Two checks, because each rules out a different failure and neither is sufficient alone.
    # The profile score rejects a wrong key: XOR of ASCII against an ASCII key stays printable,
    # so a printable-ratio test cannot tell a right key from a wrong one. The printable ratio
    # rejects input that was never obfuscated text at all: deflate output over highly repetitive
    # input has enough residual structure to score respectably on the profile, but decodes to
    # bytes that are mostly unprintable.
    printable = sum(1 for b in decoded if 0x20 <= b < 0x7F or b in (9, 10, 13)) / len(decoded)
    return plaintext_score(decoded, profile) >= PLAUSIBILITY_THRESHOLD and printable >= 0.9


def analyse(ciphertext: bytes, maximum: int = 40, profile: dict[int, float] | None = None) -> dict:
    """Full recovery attempt, reporting the reasoning rather than only the answer.

    The index of coincidence ranking decides whether the input is a byte-wise transform of
    structured text at all. It is a poor way to choose the exact length, because slices get
    shorter as the candidate length grows and the estimate is biased upward on short slices, so a
    long wrong length can outscore the right one. The length is therefore settled by decoding at
    every candidate and keeping the one whose plaintext scores highest, with ties broken towards
    the shorter key. A key that is too short leaves most of the text still encoded and scores
    correspondingly worse, and a key that is a multiple of the true length reduces to it.
    """
    ranking = guess_key_length(ciphertext, maximum)
    if not ranking:
        return {
            "recovered": False,
            "key_length": None,
            "reason": "ciphertext too short to analyse",
            "note": "at least 32 bytes are needed for the slice statistics to mean anything",
            "top_lengths": [],
        }

    best = max(ranking, key=lambda c: c.score)
    structured = best.score >= IC_PLAINTEXT_FLOOR
    if not structured:
        return {
            "recovered": False,
            "structured": False,
            "key_length": None,
            "key": None,
            "top_lengths": ranking[:5],
            "note": (
                f"index of coincidence peaks at only {best.score:.4f}, below the "
                f"{IC_PLAINTEXT_FLOOR} expected of a byte-wise transform of structured text. "
                f"The input is more likely compressed or encrypted than obfuscated, so no key "
                f"is reported."
            ),
        }

    scored: list[tuple[float, int, bytes]] = []
    for candidate in sorted(c.length for c in ranking):
        key = reduce_period(recover_key(ciphertext, candidate, profile))
        decoded = bytes(b ^ key[i % len(key)] for i, b in enumerate(ciphertext[:2048]))
        scored.append((plaintext_score(decoded, profile), len(key), key))

    if scored:
        top = max(score for score, _, _ in scored)
        # Anything within a whisker of the best decode is the same answer; prefer the shortest.
        finalists = [entry for entry in scored if entry[0] >= top * 0.98]
        _, _, key = min(finalists, key=lambda entry: entry[1])
        if looks_like_repeating_xor(ciphertext, key, profile):
            return {
                "recovered": True,
                "structured": True,
                "key_length": len(key),
                "key": key,
                "top_lengths": ranking[:5],
                "note": (
                    f"index of coincidence peaks at {best.score:.4f} (length {best.length}), "
                    f"which indicates a byte-wise transform of structured text. Decoding at every "
                    f"candidate length and keeping the best-scoring plaintext gives a key of "
                    f"{len(key)} bytes; multiples of the true length score similarly on the slice "
                    f"statistics alone, so the shortest equivalent is reported."
                ),
            }

    return {
        "recovered": False,
        "structured": True,
        "key_length": None,
        "key": None,
        "top_lengths": ranking[:5],
        "note": (
            f"slice statistics suggest a repeating-key transform (peak {best.score:.4f}) but no "
            f"candidate length up to {maximum} produced a plausible decode. The key may be "
            f"longer, or the transform may not be a simple XOR."
        ),
    }
