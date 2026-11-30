from __future__ import annotations

import gzip
import json
import os
import zlib
from pathlib import Path

import pytest

from saveformat.analysis import (
    detect_signature,
    entropy,
    find_embedded,
    index_of_coincidence,
    inspect,
    printable_ratio,
    strings,
    try_inflate,
)

FIXTURES = Path(__file__).parent / "fixtures"


def _raw_deflate(data: bytes) -> bytes:
    """A headerless deflate stream, which some containers store without any framing."""
    compressor = zlib.compressobj(wbits=-15)
    return compressor.compress(data) + compressor.flush()


TEXT = json.dumps({"coins": 99999, "player": "test_player", "level": 42}).encode()


class TestEntropy:
    def test_uniform_data_is_near_the_ceiling(self):
        assert entropy(os.urandom(8192)) > 7.9

    def test_repeated_byte_is_zero(self):
        assert entropy(b"\x41" * 1000) == 0.0

    def test_text_sits_in_the_middle(self):
        assert 3.0 < entropy(TEXT * 20) < 6.0

    def test_empty_input(self):
        assert entropy(b"") == 0.0

    def test_compression_raises_entropy(self):
        assert entropy(zlib.compress(TEXT * 50)) > entropy(TEXT * 50)


class TestSignatures:
    @pytest.mark.parametrize(
        "prefix,label",
        [
            (b"\x1f\x8b\x08", "gzip"),
            (b"\x78\x9c", "zlib (default compression)"),
            (b"PK\x03\x04", "zip"),
            (b"SQLite format 3\x00", "sqlite3"),
            (b"bplist00", "apple binary plist"),
        ],
    )
    def test_recognised(self, prefix, label):
        assert detect_signature(prefix + b"rest of the file") == label

    def test_unknown_prefix(self):
        assert detect_signature(b"QQQQ nothing here") is None

    def test_embedded_signature_is_found_at_its_offset(self):
        blob = b"\x00" * 32 + gzip.compress(TEXT)
        assert (32, "gzip") in find_embedded(blob)


class TestIndexOfCoincidence:
    def test_random_data_is_near_one_over_256(self):
        assert index_of_coincidence(os.urandom(20000)) == pytest.approx(1 / 256, abs=0.002)

    def test_text_is_well_above_random(self):
        assert index_of_coincidence(TEXT * 20) > 0.04

    def test_xor_preserves_it(self):
        """The property the whole key-recovery technique depends on."""
        plain = TEXT * 20
        xored = bytes(b ^ 0x5A for b in plain)
        assert index_of_coincidence(xored) == pytest.approx(index_of_coincidence(plain))

    def test_short_input(self):
        assert index_of_coincidence(b"a") == 0.0


class TestInspect:
    def test_text_is_classified_as_text(self):
        assert inspect(TEXT * 10).looks_like == "text"

    def test_gzip_is_recognised(self):
        assert inspect(gzip.compress(TEXT)).looks_like == "gzip"

    def test_random_data_is_reported_as_compressed_or_encrypted(self):
        report = inspect(os.urandom(4096))
        assert report.looks_like == "compressed or encrypted"
        assert any("indistinguishable by entropy" in n for n in report.notes)

    def test_xored_text_is_flagged_as_reversibly_transformed(self):
        report = inspect(bytes(b ^ 0x05 for b in TEXT * 20))
        assert any("index of coincidence" in n for n in report.notes)

    def test_random_data_gets_no_index_of_coincidence_note(self):
        report = inspect(os.urandom(4096))
        assert not any("index of coincidence" in n for n in report.notes)

    def test_empty_input_does_not_raise(self):
        assert inspect(b"").size == 0


class TestHelpers:
    def test_printable_ratio(self):
        assert printable_ratio(b"hello world") == 1.0
        assert printable_ratio(bytes(range(0, 32))) < 0.2

    def test_strings_finds_runs_and_respects_the_minimum(self):
        blob = b"\x00\x01short\x00\x02" + b"a_long_enough_run" + b"\xff"
        assert "a_long_enough_run" in strings(blob, minimum=6)
        assert "short" not in strings(blob, minimum=6)

    @pytest.mark.parametrize(
        "compressor",
        [
            lambda d: zlib.compress(d),
            lambda d: gzip.compress(d),
            _raw_deflate,
        ],
        ids=["zlib", "gzip", "raw-deflate"],
    )
    def test_try_inflate_handles_every_framing(self, compressor):
        assert try_inflate(compressor(TEXT)) == TEXT

    def test_try_inflate_returns_none_for_non_compressed_data(self):
        assert try_inflate(b"just some plain text here") is None


class TestAgainstFixtures:
    def test_every_fixture_can_be_inspected_without_raising(self):
        for path in sorted(FIXTURES.glob("*")):
            assert inspect(path.read_bytes()) is not None

    def test_the_obfuscated_fixture_presents_as_ordinary_gzip(self):
        """The inverted-layering format: nothing at the file level hints at the XOR."""
        report = inspect((FIXTURES / "gzip_over_xor.bin").read_bytes())
        assert report.signature == "gzip"

    def test_but_its_inflated_payload_is_flagged(self):
        inflated = try_inflate((FIXTURES / "gzip_over_xor.bin").read_bytes())
        assert any("index of coincidence" in n for n in inspect(inflated).notes)


def test_inspection_respects_expansion_limit():
    assert try_inflate(zlib.compress(b" " * (8 * 1024 * 1024 + 1))) is None
    assert try_inflate(zlib.compress(b"short")[:-1]) is None
