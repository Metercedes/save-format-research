#!/usr/bin/env python3
"""Build test fixtures that reproduce each container shape.

Every fixture is synthesised from the format description. None is a real save file, so no
copyrighted game data, no key extracted from a binary, and no device or account identifier from
anyone's device is committed here. The payloads are invented and the keys are literals visible in
this script.

Synthesising them is also what makes the tests meaningful: a fixture built from the documented
structure fails if the documentation and the code disagree.
"""

from __future__ import annotations

import hashlib
import json
import struct
import zlib
from pathlib import Path

from saveformat.codec import Gzip

FIXTURES = Path(__file__).resolve().parents[1] / "tests" / "fixtures"

SAMPLE = {
    "player": {"name": "test_player", "level": 42, "experience": 128400},
    "wallet": {"coins": 99999, "gems": 1250},
    "unlocked": ["starter", "forest", "cavern"],
    "settings": {"music": True, "sfx": True, "language": "en"},
    "statistics": {"runs": 314, "best_distance": 15920.5, "deaths": 27},
}


def payload() -> bytes:
    return json.dumps(SAMPLE, separators=(",", ":")).encode()


def klei_lua() -> bytes:
    lua = (
        b"return {player={name='test_player',level=42},"
        b"wallet={coins=99999,gems=1250},unlocked={'starter','forest','cavern'}}"
    )
    compressed = zlib.compress(lua, 6)
    header = struct.pack("<4I", 1, 0, len(lua), zlib.crc32(lua) & 0xFFFFFFFF)
    import base64

    return b"KLEI     1D" + base64.b64encode(header + compressed)


def gzip_over_xor(key: int = 0x05) -> bytes:
    obfuscated = bytes(b ^ key for b in payload())
    return Gzip().encode(obfuscated)


def offset_xor_gzip(key: bytes = b"\xdd\xed\x60\xb0", bias: int = 56) -> bytes:
    compressed = Gzip().encode(payload())
    return bytes(((b + i - bias) & 0xFF) ^ key[i % len(key)] for i, b in enumerate(compressed))


def vendor_header(salt: bytes = b"fixture") -> bytes:
    # The body is left in clear here. The real format encrypts it, but the structural point being
    # tested is the header layout and the digest over the payload, and shipping an AES key is
    # exactly what this repository avoids.
    body = payload()
    digest = hashlib.md5(body + salt).digest()
    return b"YSAE" + struct.pack("<II16s", 3, len(body), digest) + body


def json_envelope(salt: bytes = b"fixture-salt") -> bytes:
    serialised = json.dumps(SAMPLE, separators=(",", ":"))
    digest = hashlib.md5(serialised.encode() + salt).hexdigest()
    return json.dumps({"hash": digest, "data": SAMPLE}, separators=(",", ":")).encode()


def crc32_suffix() -> bytes:
    body = payload()
    return zlib.compress(body, 6) + struct.pack("<I", zlib.crc32(body) & 0xFFFFFFFF)


def varied_payload() -> bytes:
    """A payload with no internal repetition.

    Key-length analysis reads periodicity out of the ciphertext, so a plaintext that is itself
    periodic - the same record repeated - produces a second periodicity that competes with the
    key. Realistic save data varies from record to record, and the fixture has to as well or the
    tests measure the wrong thing.
    """
    import random

    rng = random.Random(20260309)
    names = ["aurora", "basalt", "cinder", "dawn", "ember", "frost", "glade", "harbor"]
    items = ["sword", "shield", "potion", "scroll", "gem", "relic", "charm", "totem"]
    players = [
        {
            "name": f"{rng.choice(names)}_{index}",
            "level": rng.randint(1, 99),
            "coins": rng.randint(0, 999999),
            "inventory": rng.sample(items, 3),
            "position": {"x": round(rng.uniform(-500, 500), 2), "y": round(rng.uniform(0, 200), 2)},
        }
        for index in range(40)
    ]
    return json.dumps({"players": players}, separators=(",", ":")).encode()


def xor_ciphertext(key: bytes = b"S3cr3tK3yV4lu3!") -> bytes:
    """A repeating-key XOR sample over non-repeating plaintext, for the key-recovery tests."""
    plain = varied_payload()
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(plain))


def corrupted() -> bytes:
    blob = bytearray(gzip_over_xor())
    blob[len(blob) // 2] ^= 0xFF
    return bytes(blob)


def main() -> None:
    FIXTURES.mkdir(parents=True, exist_ok=True)
    files = {
        "klei_lua.bin": klei_lua(),
        "gzip_over_xor.bin": gzip_over_xor(),
        "offset_xor_gzip.bin": offset_xor_gzip(),
        "vendor_header.bin": vendor_header(),
        "json_envelope.json": json_envelope(),
        "crc32_suffix.bin": crc32_suffix(),
        "xor_ciphertext.bin": xor_ciphertext(),
        "corrupted.bin": corrupted(),
        "truncated.bin": gzip_over_xor()[:12],
        "empty.bin": b"",
    }
    for name, data in files.items():
        (FIXTURES / name).write_bytes(data)
    for name in sorted(files):
        print(f"wrote {name} ({len(files[name])} bytes)")


if __name__ == "__main__":
    main()
