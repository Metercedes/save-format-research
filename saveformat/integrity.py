"""Integrity schemes found in save containers, and the checks a modification pipeline needs.

None of these are message authentication codes. A digest over the payload with a constant salt
detects accidental corruption and casual editing; it does not resist anyone who has the binary,
because the salt is in it. That distinction is the point of the module: the schemes are modelled
faithfully so a round-trip can be verified, and documented as tamper-evidence rather than security.
"""

from __future__ import annotations

import hashlib
import hmac
import zlib
from abc import ABC, abstractmethod
from dataclasses import dataclass


class IntegrityError(Exception):
    pass


class IntegrityScheme(ABC):
    """Computes and verifies the check value for a payload."""

    name: str = "scheme"

    @abstractmethod
    def compute(self, payload: bytes) -> bytes: ...

    def verify(self, payload: bytes, expected: bytes) -> bool:
        return hmac.compare_digest(self.compute(payload), expected)


@dataclass
class Crc32(IntegrityScheme):
    big_endian: bool = False
    name: str = "crc32"

    def compute(self, payload: bytes) -> bytes:
        value = zlib.crc32(payload) & 0xFFFFFFFF
        return value.to_bytes(4, "big" if self.big_endian else "little")


@dataclass
class SaltedDigest(IntegrityScheme):
    """``digest(salt + payload)`` or ``digest(payload + salt)``.

    The position of the salt is the whole difference between recovering the scheme in an afternoon
    and not recovering it at all, and it cannot be determined by looking at the digest. It is found
    by trying both against a known-good file, which is what :func:`identify_scheme` does.
    """

    algorithm: str = "md5"
    salt: bytes = b""
    append: bool = True
    hex_output: bool = False
    name: str = "salted-digest"

    def compute(self, payload: bytes) -> bytes:
        data = payload + self.salt if self.append else self.salt + payload
        digest = hashlib.new(self.algorithm, data).digest()
        return digest.hex().encode() if self.hex_output else digest


@dataclass
class Hmac(IntegrityScheme):
    algorithm: str = "sha256"
    key: bytes = b""
    hex_output: bool = False
    name: str = "hmac"

    def compute(self, payload: bytes) -> bytes:
        digest = hmac.new(self.key, payload, self.algorithm).digest()
        return digest.hex().encode() if self.hex_output else digest


def identify_scheme(
    payload: bytes, expected: bytes, candidate_salts: list[bytes] | None = None
) -> IntegrityScheme | None:
    """Find which scheme produces ``expected`` for ``payload``.

    Given one file whose check value is known good, the construction can be recovered by
    enumerating the small space of plausible schemes. This is how the salted-MD5 headers in this
    corpus were identified: the digest alone says nothing, but a digest that matches under exactly
    one of these constructions identifies it.
    """
    salts = [b"", *(candidate_salts or [])]
    for algorithm in ("md5", "sha1", "sha256"):
        for salt in salts:
            for append in (True, False):
                for hex_output in (False, True):
                    scheme = SaltedDigest(algorithm, salt, append, hex_output)
                    if scheme.verify(payload, expected):
                        return scheme
    for big_endian in (False, True):
        scheme = Crc32(big_endian)
        if scheme.verify(payload, expected):
            return scheme
    return None


@dataclass
class IntegrityResult:
    valid: bool
    expected: bytes
    actual: bytes

    @property
    def summary(self) -> str:
        if self.valid:
            return "check value matches"
        return f"mismatch: stored {self.expected.hex()}, computed {self.actual.hex()}"


def check(scheme: IntegrityScheme, payload: bytes, stored: bytes) -> IntegrityResult:
    actual = scheme.compute(payload)
    return IntegrityResult(hmac.compare_digest(actual, stored), stored, actual)
