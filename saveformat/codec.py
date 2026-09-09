"""Composable transforms for the layers a save container is built from.

Every format encountered here is a stack: some combination of a magic header, a length or version
struct, base64, an obfuscation pass, compression, and finally a serialised payload. Modelling each
layer as an invertible transform means a format is a list rather than a bespoke parser, and it
means the decode and encode paths cannot drift apart, because encode is decode reversed.
"""

from __future__ import annotations

import base64
import gzip
import re
import struct
import zlib
from abc import ABC, abstractmethod
from dataclasses import dataclass


class CodecError(Exception):
    pass


class Layer(ABC):
    """One invertible transform. ``decode`` moves towards the payload, ``encode`` back to disk."""

    name: str = "layer"

    @abstractmethod
    def decode(self, data: bytes) -> bytes: ...

    @abstractmethod
    def encode(self, data: bytes) -> bytes: ...


@dataclass
class Magic(Layer):
    """A fixed prefix. ``check_length`` allows verifying fewer bytes than the prefix occupies."""

    prefix: bytes
    check_length: int | None = None
    name: str = "magic"

    def decode(self, data: bytes) -> bytes:
        checked = self.check_length if self.check_length is not None else len(self.prefix)
        if not data.startswith(self.prefix[:checked]):
            raise CodecError(
                f"magic mismatch: expected {self.prefix[:checked]!r}, found {data[:checked]!r}"
            )
        return data[len(self.prefix) :]

    def encode(self, data: bytes) -> bytes:
        return self.prefix + data


@dataclass
class Base64(Layer):
    urlsafe: bool = False
    name: str = "base64"

    def decode(self, data: bytes) -> bytes:
        # validate=True matters: without it the standard library silently discards characters
        # outside the alphabet, so a file that is not base64 at all decodes to plausible-looking
        # garbage instead of failing. That turns a wrong guess about the format into a wrong
        # answer rather than an error.
        alphabet = rb"A-Za-z0-9_\-" if self.urlsafe else rb"A-Za-z0-9+/"
        stripped = re.sub(rb"[^%s=]" % alphabet, b"", data)
        if stripped != data.strip():
            raise CodecError("input contains characters outside the base64 alphabet")
        decoder = base64.urlsafe_b64decode if self.urlsafe else base64.b64decode
        try:
            return decoder(stripped + b"=" * (-len(stripped) % 4))
        except Exception as error:
            raise CodecError(f"not valid base64: {error}") from error

    def encode(self, data: bytes) -> bytes:
        encoder = base64.urlsafe_b64encode if self.urlsafe else base64.b64encode
        return encoder(data)


@dataclass
class Zlib(Layer):
    level: int = 6
    name: str = "zlib"

    def decode(self, data: bytes) -> bytes:
        if not data:
            raise CodecError("zlib inflate failed: input is empty")
        try:
            return zlib.decompress(data)
        except zlib.error as error:
            raise CodecError(f"zlib inflate failed: {error}") from error

    def encode(self, data: bytes) -> bytes:
        return zlib.compress(data, self.level)


@dataclass
class Gzip(Layer):
    level: int = 6
    name: str = "gzip"

    def decode(self, data: bytes) -> bytes:
        if not data:
            raise CodecError("gzip inflate failed: input is empty")
        try:
            return gzip.decompress(data)
        except (OSError, EOFError, zlib.error) as error:
            raise CodecError(f"gzip inflate failed: {error}") from error

    def encode(self, data: bytes) -> bytes:
        """Emit the gzip container explicitly rather than via ``gzip.compress``.

        The standard library writes an OS identifier byte whose value has changed between
        CPython releases, so ``gzip.compress`` is not byte-stable across interpreter versions.
        Fixtures generated on one version then fail to reproduce on another. Writing the
        ten-byte header here - magic, method, flags, zeroed mtime, XFL, OS 255 "unknown" -
        followed by a raw deflate stream and the CRC32 and length trailer, makes the output
        depend only on the input.
        """
        compressor = zlib.compressobj(self.level, zlib.DEFLATED, -zlib.MAX_WBITS)
        body = compressor.compress(data) + compressor.flush()
        header = b"\x1f\x8b\x08\x00" + b"\x00\x00\x00\x00" + b"\x00\xff"
        trailer = struct.pack("<II", zlib.crc32(data) & 0xFFFFFFFF, len(data) & 0xFFFFFFFF)
        return header + body + trailer


@dataclass
class ConstantXor(Layer):
    """Repeating-key XOR, the most common obfuscation layer in this corpus."""

    key: bytes
    name: str = "xor"

    def __post_init__(self) -> None:
        if not self.key:
            raise CodecError("XOR key must not be empty")

    def decode(self, data: bytes) -> bytes:
        key = self.key
        return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))

    encode = decode


@dataclass
class OffsetXor(Layer):
    """Position-dependent XOR: ``plain = ((cipher ^ key[i % len]) - i + bias) & 0xFF``.

    Worth its own class because it defeats the usual recovery shortcut. XORing ciphertext against a
    known header recovers a key that works for the first byte and fails immediately afterwards, so
    the stream looks like a plain repeating-key XOR that has somehow been implemented wrongly. The
    subtraction of the index is what makes it position-dependent.
    """

    key: bytes
    bias: int = 0
    name: str = "offset-xor"

    def decode(self, data: bytes) -> bytes:
        key = self.key
        return bytes(((b ^ key[i % len(key)]) - i + self.bias) & 0xFF for i, b in enumerate(data))

    def encode(self, data: bytes) -> bytes:
        key = self.key
        return bytes(((b + i - self.bias) & 0xFF) ^ key[i % len(key)] for i, b in enumerate(data))


@dataclass
class Header(Layer):
    """A fixed-size struct-prefixed body.

    Decoding drops the header and returns the body; the parsed fields are exposed through
    :meth:`fields` for a format that needs them. ``length_field`` names the field that holds the
    body length, which is used to trim trailing padding.
    """

    fmt: str
    field_names: tuple[str, ...]
    length_field: str | None = None
    name: str = "header"

    @property
    def size(self) -> int:
        return struct.calcsize(self.fmt)

    def fields(self, data: bytes) -> dict[str, int]:
        if len(data) < self.size:
            raise CodecError(f"need {self.size} header bytes, found {len(data)}")
        values = struct.unpack(self.fmt, data[: self.size])
        return dict(zip(self.field_names, values, strict=True))

    def decode(self, data: bytes) -> bytes:
        parsed = self.fields(data)
        body = data[self.size :]
        if self.length_field:
            declared = parsed[self.length_field]
            if declared > len(body):
                raise CodecError(
                    f"header declares {declared} bytes of payload but only {len(body)} follow"
                )
            body = body[:declared]
        return body

    def encode(self, data: bytes) -> bytes:
        values = [len(data) if n == self.length_field else 0 for n in self.field_names]
        return struct.pack(self.fmt, *values) + data


class Pipeline:
    """An ordered stack of layers, outermost first."""

    def __init__(self, *layers: Layer):
        self.layers = list(layers)

    def decode(self, data: bytes) -> bytes:
        for layer in self.layers:
            data = layer.decode(data)
        return data

    def encode(self, data: bytes) -> bytes:
        for layer in reversed(self.layers):
            data = layer.encode(data)
        return data

    def describe(self) -> str:
        return " -> ".join(layer.name for layer in self.layers)

    def __repr__(self) -> str:
        return f"Pipeline({self.describe()})"
