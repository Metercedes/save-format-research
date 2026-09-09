from __future__ import annotations

import gzip
import zlib

import pytest

from saveformat.codec import (
    Base64,
    CodecError,
    ConstantXor,
    Gzip,
    Header,
    Magic,
    OffsetXor,
    Pipeline,
    Zlib,
)

PAYLOAD = b'{"coins":99999,"level":42,"name":"test_player"}'


class TestLayersRoundTrip:
    @pytest.mark.parametrize(
        "layer",
        [
            Base64(),
            Base64(urlsafe=True),
            Zlib(),
            Gzip(),
            ConstantXor(b"\x05"),
            ConstantXor(b"key"),
            OffsetXor(key=b"\xdd\xed\x60\xb0", bias=56),
            Magic(b"DEMO"),
        ],
        ids=lambda layer: layer.name + ("-urlsafe" if getattr(layer, "urlsafe", False) else ""),
    )
    def test_encode_then_decode_is_identity(self, layer):
        assert layer.decode(layer.encode(PAYLOAD)) == PAYLOAD

    def test_gzip_encoding_is_deterministic(self):
        # mtime is pinned, so a fixture regenerates byte-identically.
        assert Gzip().encode(PAYLOAD) == Gzip().encode(PAYLOAD)

    def test_constant_xor_is_its_own_inverse(self):
        layer = ConstantXor(b"\x05")
        assert layer.encode(layer.encode(PAYLOAD)) == PAYLOAD

    def test_empty_xor_key_is_rejected(self):
        with pytest.raises(CodecError):
            ConstantXor(b"")


class TestOffsetXor:
    KEY = b"\xdd\xed\x60\xb0"

    def test_round_trip(self):
        layer = OffsetXor(key=self.KEY, bias=56)
        assert layer.decode(layer.encode(PAYLOAD)) == PAYLOAD

    def test_it_is_not_a_plain_repeating_xor(self):
        """The distinguishing property: a constant-key XOR cannot reproduce it."""
        offset = OffsetXor(key=self.KEY, bias=56).encode(PAYLOAD)
        constant = ConstantXor(self.KEY).encode(PAYLOAD)
        assert offset != constant

    def test_only_the_first_byte_agrees_with_a_naive_key_recovery(self):
        """Why the scheme is easy to misdiagnose.

        XORing the ciphertext against known plaintext recovers a key that decodes byte zero and
        then diverges, which reads as corruption rather than as a different construction.
        """
        cipher = OffsetXor(key=self.KEY, bias=56).encode(PAYLOAD)
        naive_key = bytes(c ^ p for c, p in zip(cipher[:4], PAYLOAD[:4], strict=True))
        naive = ConstantXor(naive_key).decode(cipher)
        assert naive[0] == PAYLOAD[0]
        assert naive[1:8] != PAYLOAD[1:8]

    def test_error_grows_with_position(self):
        """The index term is visible as a linear drift, which is the clue to the real scheme."""
        cipher = OffsetXor(key=self.KEY, bias=0).encode(PAYLOAD)
        naive = ConstantXor(self.KEY).decode(cipher)
        deltas = [(naive[i] - PAYLOAD[i]) & 0xFF for i in range(1, 6)]
        assert deltas == [1, 2, 3, 4, 5]


class TestHeader:
    def test_fields_are_parsed(self):
        header = Header("<4I", ("version", "reserved", "size", "checksum"))
        blob = header.encode(PAYLOAD)
        assert header.fields(blob)["version"] == 0
        assert header.decode(blob) == PAYLOAD

    def test_length_field_trims_trailing_padding(self):
        header = Header("<II", ("version", "length"), length_field="length")
        blob = header.encode(PAYLOAD) + b"\x00" * 32
        assert header.decode(blob) == PAYLOAD

    def test_a_length_past_the_end_is_rejected(self):
        import struct

        header = Header("<II", ("version", "length"), length_field="length")
        blob = struct.pack("<II", 1, 9999) + PAYLOAD
        with pytest.raises(CodecError, match="declares"):
            header.decode(blob)

    def test_short_buffer_is_rejected(self):
        with pytest.raises(CodecError, match="header bytes"):
            Header("<4I", ("a", "b", "c", "d")).fields(b"\x00")


class TestMagic:
    def test_mismatch_is_rejected_with_both_values(self):
        with pytest.raises(CodecError, match="magic mismatch"):
            Magic(b"DEMO").decode(b"XXXXrest")

    def test_partial_check_length_tolerates_a_varying_tail(self):
        """Validating fewer bytes than the magic occupies, because the last byte varies."""
        layer = Magic(b"KLEI     1D", check_length=10)
        assert layer.decode(b"KLEI     1X" + PAYLOAD) == PAYLOAD


class TestPipeline:
    def test_layers_compose_in_order(self):
        pipeline = Pipeline(Magic(b"DEMO"), Base64(), Gzip())
        assert pipeline.decode(pipeline.encode(PAYLOAD)) == PAYLOAD

    def test_describe_lists_the_stack(self):
        assert Pipeline(Magic(b"D"), Base64(), Zlib()).describe() == "magic -> base64 -> zlib"

    def test_ordering_matters(self):
        """gzip(xor(x)) and xor(gzip(x)) are different files. This is the whole point of one
        of the documented formats."""
        gzip_over_xor = Pipeline(Gzip(), ConstantXor(b"\x05")).encode(PAYLOAD)
        xor_over_gzip = Pipeline(ConstantXor(b"\x05"), Gzip()).encode(PAYLOAD)
        assert gzip_over_xor != xor_over_gzip
        # Only the first presents to the filesystem as an ordinary gzip stream.
        assert gzip_over_xor.startswith(b"\x1f\x8b")
        assert not xor_over_gzip.startswith(b"\x1f\x8b")

    def test_empty_pipeline_is_identity(self):
        assert Pipeline().decode(PAYLOAD) == PAYLOAD


class TestMalformedInput:
    @pytest.mark.parametrize("layer", [Zlib(), Gzip(), Base64()], ids=lambda x: x.name)
    def test_garbage_raises_codec_error_not_a_library_exception(self, layer):
        with pytest.raises(CodecError):
            layer.decode(b"\xff\xfe\xfd\xfc not a valid stream at all")

    def test_truncated_gzip_is_reported(self):
        with pytest.raises(CodecError, match="gzip"):
            Gzip().decode(gzip.compress(PAYLOAD)[:10])

    def test_corrupted_zlib_is_reported(self):
        blob = bytearray(zlib.compress(PAYLOAD))
        blob[len(blob) // 2] ^= 0xFF
        with pytest.raises(CodecError):
            Zlib().decode(bytes(blob))

    def test_empty_input(self):
        with pytest.raises(CodecError):
            Gzip().decode(b"")
