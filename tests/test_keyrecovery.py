from __future__ import annotations

import gzip
import json
import random

import pytest

from saveformat.keyrecovery import (
    analyse,
    guess_key_length,
    looks_like_repeating_xor,
    recover_key,
    recover_key_from_known_plaintext,
)


def _varied_payload() -> bytes:
    """Non-repeating plaintext, which is what the technique requires. See TestLimitations."""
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


SAMPLE = _varied_payload()


def encrypt(plain: bytes, key: bytes) -> bytes:
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(plain))


class TestKeyLength:
    @pytest.mark.parametrize(
        "key",
        [
            b"S3cr3t",
            b"S3cr3tK3yV4lu3!",
            b"a-fifteen-char!",
            b"a-longer-key-here-ok",
        ],
        ids=lambda k: f"len{len(k)}",
    )
    def test_true_length_or_a_multiple_leads_the_ranking(self, key):
        cipher = encrypt(SAMPLE, key)
        top = [c.length for c in guess_key_length(cipher)[:6]]
        assert any(length % len(key) == 0 for length in top)

    @pytest.mark.parametrize("key", [b"K", b"ab", b"key"], ids=lambda k: f"len{len(k)}")
    def test_ranking_alone_is_unreliable_for_very_short_keys(self, key):
        """Why analyse() does not trust the ranking to pick the length.

        Slices get shorter as the candidate length grows, and the index of coincidence is biased
        upward on short slices, so a long wrong length can outscore a short right one. For a
        one-byte key every length scores well, because every slice really is single-byte encoded.
        The ranking is therefore used to decide whether the input is obfuscated text at all, and
        the length is settled by decoding.
        """
        cipher = encrypt(SAMPLE, key)
        leader = guess_key_length(cipher)[0].length
        assert leader >= len(key)
        # The end-to-end path still recovers it exactly.
        assert analyse(cipher)["key"] == key

    def test_multiples_of_the_true_length_also_score_highly(self):
        """Expected, and the reason the smallest leader is chosen rather than the highest score."""
        key = b"key"
        ranking = guess_key_length(encrypt(SAMPLE, key), maximum=20)
        leaders = {c.length for c in ranking[:6]}
        assert len(key) in leaders
        assert leaders & {6, 9, 12}

    def test_short_input_returns_nothing_rather_than_guessing(self):
        assert guess_key_length(b"ab") == []


class TestKeyRecovery:
    @pytest.mark.parametrize(
        "key",
        [b"K", b"ab", b"key", b"S3cr3t", b"S3cr3tK3yV4lu3!", b"a-longer-key-here-ok"],
        ids=lambda k: f"len{len(k)}",
    )
    def test_key_is_recovered_from_ciphertext_alone(self, key):
        assert recover_key(encrypt(SAMPLE, key), len(key)) == key

    @pytest.mark.parametrize(
        "key",
        [b"K", b"ab", b"key", b"S3cr3t", b"S3cr3tK3yV4lu3!", b"a-longer-key-here-ok"],
        ids=lambda k: f"len{len(k)}",
    )
    def test_end_to_end_recovery_finds_the_exact_key(self, key):
        """No key length supplied: the length is determined from the ciphertext too."""
        result = analyse(encrypt(SAMPLE, key))
        assert result["recovered"]
        assert result["key"] == key

    def test_recovered_key_decrypts_the_payload(self):
        key = b"S3cr3tK3yV4lu3!"
        cipher = encrypt(SAMPLE, key)
        recovered = recover_key(cipher, len(key))
        assert encrypt(cipher, recovered) == SAMPLE

    def test_known_plaintext_recovers_key_bytes_directly(self):
        """A gzip header is enough known plaintext, and every container here wraps one."""
        key = b"\xdd\xed\x60\xb0"
        cipher = encrypt(gzip.compress(SAMPLE, mtime=0), key)
        assert recover_key_from_known_plaintext(cipher, b"\x1f\x8b\x08\x00") == key

    def test_known_plaintext_past_the_end_is_rejected(self):
        with pytest.raises(ValueError):
            recover_key_from_known_plaintext(b"ab", b"abcdef")

    def test_plausibility_check_rejects_a_wrong_key(self):
        cipher = encrypt(SAMPLE, b"correct-key")
        assert looks_like_repeating_xor(cipher, b"correct-key")
        assert not looks_like_repeating_xor(cipher, b"wrong-key!!")


class TestEndToEnd:
    def test_analyse_recovers_the_key_and_explains_itself(self):
        key = b"S3cr3tK3yV4lu3!"
        result = analyse(encrypt(SAMPLE, key))
        assert result["recovered"]
        assert result["key"] == key
        assert result["key_length"] == len(key)
        assert "index of coincidence" in result["note"]

    def test_analyse_reports_failure_on_material_it_cannot_handle(self):
        """Compressed data has no per-position structure, so recovery must not claim success."""
        result = analyse(gzip.compress(SAMPLE, mtime=0))
        assert not result["recovered"]

    def test_analyse_on_input_too_short_to_judge(self):
        assert analyse(b"xy")["recovered"] is False


class TestLimitations:
    """Conditions under which the technique does not work, asserted rather than assumed."""

    def test_periodic_plaintext_defeats_length_analysis(self):
        """The plaintext must not repeat.

        Key-length analysis reads periodicity out of the ciphertext. A plaintext that is itself
        periodic contributes a second periodicity, and the two are indistinguishable from the
        outside. This is a property of the method, not a defect in the implementation, and it is
        why the fixtures use varied records.
        """
        repetitive = b'{"coins":99999,"level":42}' * 40
        cipher = encrypt(repetitive, b"ab")
        assert analyse(cipher).get("key") != b"ab"

    def test_a_key_longer_than_the_search_bound_is_not_found(self):
        long_key = bytes(range(60, 120))
        assert not analyse(encrypt(SAMPLE, long_key), maximum=40)["recovered"]

    def test_compressed_input_is_declined_rather_than_guessed(self):
        result = analyse(gzip.compress(SAMPLE, mtime=0))
        assert not result["recovered"]
        assert result["key"] is None
