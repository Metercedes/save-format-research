from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest

from saveformat.cli import main
from saveformat.codec import CodecError
from saveformat.formats import get_profile, list_profiles
from saveformat.integrity import SaltedDigest, check, identify_scheme

FIXTURES = Path(__file__).parent / "fixtures"


class TestProfileCatalogue:
    def test_profiles_are_registered(self):
        assert len(list_profiles()) >= 6

    @pytest.mark.parametrize("profile", list_profiles(), ids=lambda p: p.key)
    def test_every_profile_is_documented(self, profile):
        assert profile.title and profile.summary and profile.layers
        assert profile.payload and profile.integrity

    @pytest.mark.parametrize("profile", list_profiles(), ids=lambda p: p.key)
    def test_no_profile_embeds_a_key(self, profile):
        """A profile describes structure. Any key is supplied by the caller at runtime."""
        text = json.dumps(
            {
                "summary": profile.summary,
                "notes": profile.notes,
                "layers": profile.layers,
                "integrity": profile.integrity,
            }
        )
        assert "key=" not in text.replace("needs_key", "")

    def test_unknown_profile_raises_with_the_known_names(self):
        with pytest.raises(KeyError, match="known:"):
            get_profile("no-such-profile")


class TestFixtureDecoding:
    def test_klei_lua(self):
        decoded = get_profile("klei-lua").build().decode((FIXTURES / "klei_lua.bin").read_bytes())
        assert decoded.startswith(b"return {")
        assert b"test_player" in decoded

    def test_gzip_over_xor(self):
        decoded = (
            get_profile("gzip-over-xor")
            .build()
            .decode((FIXTURES / "gzip_over_xor.bin").read_bytes())
        )
        assert json.loads(decoded)["wallet"]["coins"] == 99999

    def test_offset_xor_gzip(self):
        pipeline = get_profile("offset-xor-gzip").build(b"\xdd\xed\x60\xb0")
        decoded = pipeline.decode((FIXTURES / "offset_xor_gzip.bin").read_bytes())
        assert json.loads(decoded)["player"]["level"] == 42

    def test_offset_xor_with_the_wrong_key_fails_loudly(self):
        pipeline = get_profile("offset-xor-gzip").build(b"\x00\x00\x00\x00")
        with pytest.raises(CodecError):
            pipeline.decode((FIXTURES / "offset_xor_gzip.bin").read_bytes())

    def test_vendor_header_fields_and_digest(self):
        raw = (FIXTURES / "vendor_header.bin").read_bytes()
        assert raw[:4] == b"YSAE"
        version, length, digest = struct.unpack("<II16s", raw[4:28])
        body = raw[28 : 28 + length]
        assert version == 3
        scheme = SaltedDigest("md5", b"fixture", append=True)
        assert check(scheme, body, digest).valid

    def test_vendor_header_digest_scheme_can_be_recovered(self):
        """Given one known-good file, the construction is recoverable by enumeration."""
        raw = (FIXTURES / "vendor_header.bin").read_bytes()
        _, length, digest = struct.unpack("<II16s", raw[4:28])
        body = raw[28 : 28 + length]
        found = identify_scheme(body, digest, [b"fixture", b"wrong", b"example-salt"])
        assert found is not None
        assert found.compute(body) == digest

    def test_json_envelope_digest(self):
        envelope = json.loads((FIXTURES / "json_envelope.json").read_text())
        serialised = json.dumps(envelope["data"], separators=(",", ":"))
        scheme = SaltedDigest("md5", b"fixture-salt", append=True, hex_output=True)
        assert scheme.compute(serialised.encode()).decode() == envelope["hash"]

    def test_json_envelope_digest_breaks_if_reserialised_differently(self):
        """The float-canonicalisation trap: the digest covers exact bytes."""
        envelope = json.loads((FIXTURES / "json_envelope.json").read_text())
        spaced = json.dumps(envelope["data"])  # default separators add spaces
        scheme = SaltedDigest("md5", b"fixture-salt", append=True, hex_output=True)
        assert scheme.compute(spaced.encode()).decode() != envelope["hash"]

    def test_crc32_suffix(self):
        raw = (FIXTURES / "crc32_suffix.bin").read_bytes()
        body = get_profile("crc32-suffix").build().decode(raw[:-4])
        scheme = get_profile("crc32-suffix").integrity_scheme()
        assert check(scheme, body, raw[-4:]).valid


class TestCorruption:
    def test_a_corrupted_file_is_rejected_rather_than_partly_decoded(self):
        with pytest.raises(CodecError):
            get_profile("gzip-over-xor").build().decode((FIXTURES / "corrupted.bin").read_bytes())

    def test_a_truncated_file_is_rejected(self):
        with pytest.raises(CodecError):
            get_profile("gzip-over-xor").build().decode((FIXTURES / "truncated.bin").read_bytes())

    def test_an_empty_file_is_rejected(self):
        with pytest.raises(CodecError):
            get_profile("gzip-over-xor").build().decode((FIXTURES / "empty.bin").read_bytes())

    def test_the_wrong_profile_is_rejected(self):
        with pytest.raises(CodecError):
            get_profile("klei-lua").build().decode((FIXTURES / "gzip_over_xor.bin").read_bytes())


class TestCli:
    def test_inspect(self, capsys):
        assert main(["inspect", str(FIXTURES / "gzip_over_xor.bin")]) == 0
        assert "entropy" in capsys.readouterr().out

    def test_inspect_json(self, capsys):
        assert main(["inspect", str(FIXTURES / "gzip_over_xor.bin"), "--json"]) == 0
        assert json.loads(capsys.readouterr().out)["signature"] == "gzip"

    def test_recover_xor(self, capsys):
        assert main(["recover-xor", str(FIXTURES / "xor_ciphertext.bin")]) == 0
        assert "S3cr3tK3yV4lu3!" in capsys.readouterr().out

    def test_profiles_lists_every_shape(self, capsys):
        assert main(["profiles"]) == 0
        output = capsys.readouterr().out
        for profile in list_profiles():
            assert profile.key in output

    def test_decode(self, tmp_path):
        out = tmp_path / "decoded.json"
        assert (
            main(
                [
                    "decode",
                    str(FIXTURES / "gzip_over_xor.bin"),
                    "--profile",
                    "gzip-over-xor",
                    "-o",
                    str(out),
                ]
            )
            == 0
        )
        assert json.loads(out.read_text())["wallet"]["gems"] == 1250

    def test_decode_without_a_required_key_explains_why(self, capsys):
        assert (
            main(["decode", str(FIXTURES / "offset_xor_gzip.bin"), "--profile", "offset-xor-gzip"])
            == 2
        )
        assert "No key is shipped" in capsys.readouterr().err

    def test_decode_with_a_supplied_key(self, tmp_path):
        out = tmp_path / "decoded.json"
        assert (
            main(
                [
                    "decode",
                    str(FIXTURES / "offset_xor_gzip.bin"),
                    "--profile",
                    "offset-xor-gzip",
                    "--key",
                    "dded60b0",
                    "-o",
                    str(out),
                ]
            )
            == 0
        )
        assert json.loads(out.read_text())["player"]["name"] == "test_player"

    def test_missing_file(self, capsys):
        assert main(["inspect", "/nonexistent.bin"]) == 2

    def test_unknown_profile(self, capsys):
        assert main(["decode", str(FIXTURES / "gzip_over_xor.bin"), "--profile", "nope"]) == 2
