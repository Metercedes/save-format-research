# Case studies

Six container formats analysed from mobile game save files on devices I own. Each entry records
what the container turned out to be, how it was worked out, and what was interesting about it.

**No key extracted from any game binary appears here or anywhere in this repository**, and no real
save file is committed. The formats are described structurally, which is the part that transfers:
the layering, the integrity construction, and the reasoning that recovered each. Where a format
encrypts its payload, the tooling takes the key as an argument for a file you own.

---

## 1. Obfuscation applied before compression

**Shape** `gzip(XOR(json))`, single-byte key.

The file opens with `1f 8b 08`, so every tool identifies it as gzip and inflates it happily. The
inflated bytes are then not JSON, and the obvious conclusion is that the payload is encrypted
underneath the compression.

It is not. The XOR is applied to the plaintext *before* compression, so it sits inside the gzip
stream rather than around it. The usual ordering is `XOR(gzip(json))`, where the file has no
recognisable magic and the obfuscation is obvious from the first four bytes. Here the layering is
inverted, and the effect is that the file looks entirely ordinary until you inflate it.

**How it was settled.** The inflated bytes have an index of coincidence around 0.057, far above
the 0.0039 of random data. Encryption destroys that statistic; a byte-wise XOR preserves it
exactly, because XOR is a permutation of the byte alphabet. So the inner layer was reversible
rather than encrypted, and a single-byte key was recoverable by frequency analysis in one pass.

`saveformat inspect` reproduces this reasoning: it reports gzip, inflates, and flags the inflated
payload as structured text under a reversible transform.

**Integrity.** None. There is no checksum anywhere in the format, so an edited payload is accepted
with nothing to recompute. That is a real result about the format rather than a gap in the
analysis, and it is unusual in this set.

---

## 2. Position-dependent XOR

**Shape** `((cipher ^ key[i % 4]) - i + bias) & 0xFF` wrapping a gzip stream.

This one is worth the space because it is designed to be misdiagnosed.

The standard first move against a suspected XOR over compressed data is to XOR the first bytes
against the known gzip header `1f 8b 08 00`. That yields four bytes that decode byte zero
correctly and then diverge immediately. The natural reading is a corrupt file or a wrong guess
about the format.

The clue is that the error is not random. Comparing the naive decode against expected plaintext
shows the difference growing by exactly one per byte position: 1, 2, 3, 4, 5. That linear drift is
the subtracted index term made visible. Once the shape is `((c ^ k[i % n]) - i + b)`, both the key
and the bias fall out of a handful of known-plaintext bytes.

`tests/test_codec.py::TestOffsetXor` asserts both properties directly: that a naive constant-key
recovery agrees on the first byte and diverges after it, and that the deltas are `[1, 2, 3, 4, 5]`.

**Why it matters beyond games.** A transform that looks like a broken implementation of a familiar
scheme is a good way to waste an analyst's afternoon. Recognising "this is not corrupt, the error
is structured" is the transferable part.

---

## 3. Vendor header with a salted digest over an encrypted body

**Shape** four-byte vendor magic, little-endian version, little-endian body length, sixteen-byte
digest, then an AES-256-CBC body carrying a protobuf message.

The header layout came straight from `xxd`: an ASCII magic, then a small integer that matched the
observed format version, then a value that was exactly the remaining file length, then sixteen
bytes of high entropy that had to be an MD5.

A raw digest in a header gives an analyst nothing on its own. You cannot tell the algorithm, the
input range, or whether a salt is present by looking at it, and guessing wrong tells you nothing
either because every wrong guess produces the same result: no match.

What makes it recoverable is having one known-good file. The construction space is small — three
or four hash algorithms, salt before or after the payload, raw or hex output, over the ciphertext
or over the plaintext — so it can be enumerated. Exactly one combination reproduces the stored
value, and that identifies the scheme.

`saveformat.integrity.identify_scheme` is that enumeration. `tests/test_integrity.py` checks it
recovers salted MD5, SHA-1 and SHA-256 in both salt positions, hex-encoded output, and CRC32, and
that it returns nothing rather than a false positive when the salt is not in the candidate list.

**The useful detail:** the digest covers the *decrypted* payload, not the ciphertext. So it cannot
be checked until decryption has already succeeded, which means it is a correctness check on the
edit rather than a gate on reading the file.

---

## 4. JSON envelope, and the float problem

**Shape** `{"hash": "<hex>", "data": {...}}` where the digest covers the serialised bytes of the
`data` member with a constant salt appended.

The scheme is the simplest here and caused the most trouble, for a reason that has nothing to do
with cryptography.

The digest covers the exact serialised bytes. So a round-trip has to reproduce those bytes
precisely, and JSON serialisation is not canonical across languages. Python parses `1.0` as a
float and writes it back as `1.0`. JavaScript parses it to the number `1` and `JSON.stringify`
emits `1`. Read a save in one language and write it back in the other and the bytes differ, the
digest no longer matches, and the file is rejected with no indication of why — the change is
invisible because the *value* is unchanged.

The same class of problem applies to key ordering, unicode escaping, and whether separators carry
spaces. `tests/test_formats.py` asserts the failure directly: re-serialising the fixture with
default separators instead of compact ones produces a different digest.

**The general lesson.** Any integrity check over a serialised representation, rather than over a
canonical form of the data, makes the serialiser part of the format. That is worth knowing before
writing a tool that round-trips signed JSON, and it is the same reason canonicalisation exists in
JWS and in XML signatures.

---

## 5. ASCII magic over base64 over zlib, with a Lua payload

**Shape** eleven-byte ASCII magic, then base64, then a sixteen-byte little-endian header and a
zlib stream whose payload is a Lua table literal.

Structurally the most conventional container in the set, and useful mainly as a contrast: it
announces itself at every layer. The magic is readable, the base64 is obvious, and the zlib header
is standard.

Two details were worth recording. The magic is eleven bytes but only the first ten should be
validated, because the last varies across releases — validating all eleven rejects files the game
itself accepts. And the payload is a Lua table literal rather than JSON, so it needs a parser that
handles Lua's syntax: unquoted keys, single-quoted strings, `[1]=` style indices and trailing
commas. Reaching for a JSON parser here produces a confusing failure well after the format has
been correctly identified.

---

## 6. Deflate with a trailing CRC32

**Shape** a raw deflate stream with a four-byte little-endian CRC32 of the uncompressed payload
appended.

Included because it is the honest baseline. CRC32 is a corruption check. It is not keyed, it is
not a hash in the security sense, and it is recomputed in one line after an edit. It stops a
truncated download from being loaded; it stops nothing else.

---

## What none of these are

Every integrity scheme in this set is a digest with a constant salt, or a plain checksum. None is
a message authentication code, because the salt is a constant compiled into the application and
therefore available to anyone who looks.

That makes them tamper-*evident* against accidental corruption and casual editing, and not
tamper-*resistant* against anyone with the binary. This is the right trade-off for the threat these
formats actually face — a local save file on a device its owner controls, where the attacker and
the user are the same person and the real defence is server-side validation.

`saveformat.integrity` models the schemes faithfully for round-tripping and documents them as
tamper-evidence, which is what they are. A `Hmac` class is included alongside them specifically so
the difference is visible in the type system rather than only in prose.
