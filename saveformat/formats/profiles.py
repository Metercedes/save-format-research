from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from saveformat.codec import Base64, ConstantXor, Gzip, Header, Magic, OffsetXor, Pipeline, Zlib
from saveformat.integrity import Crc32, IntegrityScheme, SaltedDigest


@dataclass
class Profile:
    """One container shape.

    ``build`` returns the decode pipeline. Formats needing a key take it as an argument, so the
    profile itself holds no secret.
    """

    key: str
    title: str
    summary: str
    layers: str
    payload: str
    integrity: str
    needs_key: bool = False
    build: Callable[..., Pipeline] = field(repr=False, default=None)
    integrity_scheme: Callable[..., IntegrityScheme] | None = field(repr=False, default=None)
    notes: str = ""


def _magic_base64_zlib() -> Pipeline:
    # ASCII magic, then a base64 envelope wrapping a small binary header and a zlib stream.
    return Pipeline(
        Magic(b"KLEI     1D", check_length=10),
        Base64(),
        Header("<4I", ("version", "reserved", "uncompressed_size", "checksum"), length_field=None),
        Zlib(),
    )


def _gzip_over_xor(key: int = 0x05) -> Pipeline:
    # Note the ordering: the obfuscation is applied to the plaintext *before* compression, so the
    # file's magic is an ordinary gzip header and the XOR is invisible until it is inflated.
    return Pipeline(Gzip(), ConstantXor(bytes([key])))


def _offset_xor_over_gzip(key: bytes, bias: int = 56) -> Pipeline:
    return Pipeline(OffsetXor(key=key, bias=bias), Gzip())


def _length_prefixed_body(magic: bytes = b"YSAE") -> Pipeline:
    # Vendor magic, a version, a body length and a 16-byte digest, then the encrypted body. The
    # digest sits in the header rather than after the payload, which is what makes it recoverable:
    # its offset is fixed, so a candidate construction can be tested against a known-good file.
    return Pipeline(
        Magic(magic),
        Header("<II16s", ("version", "body_length", "digest"), length_field="body_length"),
    )


PROFILES: dict[str, Profile] = {
    "klei-lua": Profile(
        key="klei-lua",
        title="ASCII magic over base64 over zlib, Lua payload",
        summary=(
            "An 11-byte ASCII magic, then base64, then a 16-byte little-endian header and a zlib "
            "stream whose payload is a Lua table literal rather than JSON."
        ),
        layers="magic -> base64 -> header(4x uint32) -> zlib -> lua table",
        payload="Lua table literal",
        integrity="uncompressed size and a checksum field in the header",
        build=_magic_base64_zlib,
        notes=(
            "The magic is 11 bytes but only the first 10 are worth validating; the last byte "
            "varies across releases. Validating all 11 rejects files the game itself accepts."
        ),
    ),
    "gzip-over-xor": Profile(
        key="gzip-over-xor",
        title="Single-byte XOR applied before compression",
        summary=(
            "gzip(XOR(json)) rather than the far more common XOR(gzip(json)). Because the "
            "obfuscation sits inside the compression, the file presents as an ordinary gzip "
            "stream and the XOR is invisible until it is inflated."
        ),
        layers="gzip -> single-byte xor -> json",
        payload="JSON",
        integrity="none: the format has no checksum at all",
        build=_gzip_over_xor,
        notes=(
            "Anyone who assumes the usual ordering inflates the file, gets bytes that are not "
            "JSON, and concludes the payload is encrypted. The layering is the whole trick. "
            "That this format has no integrity check is a real result, not a gap in the analysis: "
            "it means an edited payload is accepted without any recomputation."
        ),
    ),
    "offset-xor-gzip": Profile(
        key="offset-xor-gzip",
        title="Position-dependent XOR over a gzip stream",
        summary=(
            "plain = ((cipher ^ key[i % 4]) - i + bias) & 0xFF, wrapping a gzip stream. The "
            "subtraction of the byte index is what distinguishes it from a plain repeating-key "
            "XOR."
        ),
        layers="offset-xor(4-byte key) -> gzip -> json",
        payload="JSON",
        integrity="none in the container; the payload is validated by round-trip before writing",
        needs_key=True,
        build=_offset_xor_over_gzip,
        notes=(
            "This defeats the standard shortcut. XORing the first bytes of the file against the "
            "known gzip header 1f 8b 08 00 yields four bytes that decode byte zero correctly and "
            "then fail, which reads as a corrupt file rather than as a different scheme. The "
            "index term is only visible once you notice the error grows linearly with position."
        ),
    ),
    "vendor-header-aes": Profile(
        key="vendor-header-aes",
        title="Vendor magic with a length and digest header over an AES-CBC body",
        summary=(
            "A four-byte vendor magic, a little-endian version, a little-endian body length and a "
            "16-byte digest, followed by an AES-256-CBC encrypted body carrying a protobuf "
            "message."
        ),
        layers="magic -> header(version, length, digest) -> aes-256-cbc -> protobuf",
        payload="protocol buffers",
        integrity="salted digest over the decrypted payload, stored in the header",
        needs_key=True,
        build=_length_prefixed_body,
        integrity_scheme=lambda salt: SaltedDigest("md5", salt, append=True),
        notes=(
            "The digest is over the decrypted plaintext, not the ciphertext, so it can only be "
            "checked after a successful decrypt. A raw digest in a header gives an analyst "
            "nothing on its own: you cannot tell the algorithm, the input range or whether a salt "
            "is present by looking at it. It is recovered by taking one known-good file and "
            "testing candidate constructions until one matches, which is what identify_scheme does."
        ),
    ),
    "json-envelope-digest": Profile(
        key="json-envelope-digest",
        title="JSON envelope with a digest over the serialised payload",
        summary=(
            'A plain JSON object of the form {"hash": "<hex>", "data": {...}} where the digest '
            "covers the exact serialised bytes of the data member."
        ),
        layers="json envelope -> json payload",
        payload="JSON",
        integrity="salted digest over the serialised data member, hex-encoded",
        build=lambda: Pipeline(),
        integrity_scheme=lambda salt: SaltedDigest("md5", salt, append=True, hex_output=True),
        notes=(
            "The hard part is not the digest, it is re-serialising byte-identically. The "
            "check covers exact bytes, so any difference in number rendering changes it. "
            "Python keeps 1.0 a float and writes back '1.0'; JavaScript parses it to the "
            "number 1 and writes '1'. A round-trip through the wrong language silently alters "
            "the payload and invalidates the digest, and the file is then rejected with no "
            "indication of why. See docs/case-studies.md."
        ),
    ),
    "crc32-suffix": Profile(
        key="crc32-suffix",
        title="Deflate stream with a trailing CRC32",
        summary=(
            "A raw deflate stream with a four-byte little-endian CRC32 of the payload appended."
        ),
        layers="zlib -> payload, crc32 suffix",
        payload="JSON",
        integrity="CRC32 over the uncompressed payload, stored little-endian after the stream",
        build=lambda: Pipeline(Zlib()),
        integrity_scheme=lambda: Crc32(big_endian=False),
        notes=(
            "CRC32 detects corruption and nothing else; it is trivially recomputed after an edit."
        ),
    ),
}


def get_profile(key: str) -> Profile:
    if key not in PROFILES:
        raise KeyError(f"unknown profile {key!r}; known: {', '.join(sorted(PROFILES))}")
    return PROFILES[key]


def list_profiles() -> list[Profile]:
    return [PROFILES[k] for k in sorted(PROFILES)]
