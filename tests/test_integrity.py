from __future__ import annotations

import hashlib
import zlib

import pytest

from saveformat.integrity import Crc32, Hmac, SaltedDigest, check, identify_scheme

PAYLOAD = b'{"coins":99999,"level":42}'


class TestSchemes:
    def test_crc32_matches_zlib(self):
        expected = (zlib.crc32(PAYLOAD) & 0xFFFFFFFF).to_bytes(4, "little")
        assert Crc32().compute(PAYLOAD) == expected

    def test_crc32_endianness_is_configurable(self):
        assert Crc32(big_endian=True).compute(PAYLOAD) == Crc32().compute(PAYLOAD)[::-1]

    def test_salt_appended_and_prepended_differ(self):
        appended = SaltedDigest("md5", b"salt", append=True).compute(PAYLOAD)
        prepended = SaltedDigest("md5", b"salt", append=False).compute(PAYLOAD)
        assert appended != prepended

    def test_appended_salt_matches_a_hand_computed_digest(self):
        scheme = SaltedDigest("md5", b"example-salt", append=True)
        assert scheme.compute(PAYLOAD) == hashlib.md5(PAYLOAD + b"example-salt").digest()

    def test_hex_output(self):
        scheme = SaltedDigest("md5", b"salt", hex_output=True)
        assert len(scheme.compute(PAYLOAD)) == 32
        assert scheme.compute(PAYLOAD).decode().isalnum()

    def test_hmac_differs_from_a_salted_digest(self):
        """The distinction that matters: a salted digest is not a MAC."""
        salted = SaltedDigest("sha256", b"key", append=False).compute(PAYLOAD)
        mac = Hmac("sha256", b"key").compute(PAYLOAD)
        assert salted != mac

    def test_verification_rejects_a_modified_payload(self):
        scheme = SaltedDigest("md5", b"salt")
        digest = scheme.compute(PAYLOAD)
        assert scheme.verify(PAYLOAD, digest)
        assert not scheme.verify(PAYLOAD + b" ", digest)


class TestSchemeIdentification:
    """Recovering the construction from one known-good file, which is how these were found."""

    @pytest.mark.parametrize("algorithm", ["md5", "sha1", "sha256"])
    @pytest.mark.parametrize("append", [True, False])
    def test_salted_digest_is_identified(self, algorithm, append):
        original = SaltedDigest(algorithm, b"example-salt", append=append)
        found = identify_scheme(PAYLOAD, original.compute(PAYLOAD), [b"example-salt", b"other"])
        assert found is not None
        assert found.compute(PAYLOAD) == original.compute(PAYLOAD)

    def test_hex_encoded_digest_is_identified(self):
        original = SaltedDigest("md5", b"another-salt", append=True, hex_output=True)
        found = identify_scheme(PAYLOAD, original.compute(PAYLOAD), [b"another-salt"])
        assert found is not None

    def test_crc32_is_identified(self):
        found = identify_scheme(PAYLOAD, Crc32().compute(PAYLOAD))
        assert isinstance(found, Crc32)

    def test_unsalted_digest_is_identified_without_a_candidate_list(self):
        found = identify_scheme(PAYLOAD, hashlib.sha256(PAYLOAD).digest())
        assert found is not None

    def test_the_wrong_salt_is_not_identified(self):
        original = SaltedDigest("md5", b"the-real-salt")
        assert identify_scheme(PAYLOAD, original.compute(PAYLOAD), [b"a-wrong-guess"]) is None

    def test_an_unrecognisable_value_returns_none(self):
        assert identify_scheme(PAYLOAD, b"\x00" * 16) is None


class TestCheck:
    def test_result_reports_both_values_on_mismatch(self):
        scheme = Crc32()
        result = check(scheme, PAYLOAD, b"\x00\x00\x00\x00")
        assert not result.valid
        assert "stored 00000000" in result.summary
        assert scheme.compute(PAYLOAD).hex() in result.summary

    def test_result_is_valid_for_a_correct_value(self):
        scheme = Crc32()
        assert check(scheme, PAYLOAD, scheme.compute(PAYLOAD)).valid
