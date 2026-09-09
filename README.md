# save-format-research

Tools for working out what an unknown binary container is, built while analysing save files from
mobile games on devices I own. It reads entropy and signatures, tells obfuscation apart from
encryption, recovers a repeating-key XOR from ciphertext alone, and identifies which digest
construction produced a checksum given one known-good file.

```
$ saveformat inspect samples/unknown.bin
unknown.bin: 198 bytes
  entropy         6.9019 bits/byte
  signature       gzip
  assessment      gzip
  inflates to     257 bytes, text
    note          index of coincidence is 0.0575, well above the 0.0039 expected of random
                  data. A byte-wise obfuscation such as XOR preserves this, so the payload is
                  probably structured text under a reversible transform rather than encrypted.

$ saveformat recover-xor samples/ciphertext.bin
key length      15
key             b'S3cr3tK3yV4lu3!'
plausible       True
```

## Scope, and what is deliberately absent

No key extracted from a game binary appears in this repository. No real save file is committed. No
game data, application container, receipt or device identifier is included.

The formats are documented structurally — layering, header layout, integrity construction — which
is the part that transfers to any other container. Where a format encrypts its payload the tooling
takes the key as an argument, for a file you own. Fixtures are synthesised from the format
descriptions, which also makes the tests meaningful: a fixture built from the written description
fails when the description and the code disagree.

## Running it

Python 3.11 or newer, no dependencies outside the standard library.

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

saveformat inspect FILE                    # entropy, signature, and what the bytes suggest
saveformat strings FILE -n 8               # printable runs
saveformat recover-xor FILE                # recover a repeating-key XOR from ciphertext
saveformat profiles                        # the documented container shapes
saveformat decode FILE --profile gzip-over-xor
pytest                                     # 149 tests
```

## Recovering a repeating-key XOR

The most transferable thing here, because the same reasoning applies to XOR-obfuscated
configuration blobs and to the short-key encoding packers use around strings.

**Key length** comes from the index of coincidence — the probability that two bytes drawn at
random from a buffer are equal. It survives XOR, because XOR is a permutation of the byte
alphabet, so bytes at positions sharing a key index remain identically encoded. Slicing the
ciphertext by a candidate length and measuring how non-uniform each slice is makes the true length
show up as a spike. Structured text sits around 0.045 and above; random bytes sit at 1/256.

**Key bytes** then come from each slice independently, either by scoring against an expected
plaintext distribution or, far more cheaply, from known plaintext. Almost every container here
wraps compressed data, so the first bytes are a gzip or zlib header — which is enough known
plaintext to read key bytes straight off, and is always worth trying first.

Two things this implementation gets right that a first attempt does not:

**The ranking does not choose the length.** Slices get shorter as the candidate length grows, and
the index of coincidence is biased upward on short slices, so a long wrong length routinely
outscores a short right one. The ranking decides only whether the input is a byte-wise transform
of structured text at all. The length is settled by decoding at every candidate and keeping the
best-scoring plaintext, then reducing the key to its shortest period, since a key recovered at
twice the true length is the real key written twice.

**A printable-character ratio cannot check the answer.** XOR of ASCII against an ASCII key yields
ASCII, so a completely wrong key still decodes to 100% printable output. Scoring against an
expected byte-frequency profile does separate them. The printable ratio is still used, but for a
different job: rejecting input that was never obfuscated text at all, since deflate output over
repetitive input scores respectably on the profile while decoding to mostly unprintable bytes.

Both checks are needed. Neither is sufficient alone, and `tests/test_keyrecovery.py` asserts each
failure mode.

## Identifying an integrity scheme

A raw digest in a header tells you nothing by itself: not the algorithm, not the input range, not
whether a salt is present. Guessing wrong tells you nothing either, because every wrong guess
produces the same non-match.

What makes it recoverable is one known-good file plus a small construction space — a few hash
algorithms, salt before or after the payload, raw or hex output. `identify_scheme` enumerates it
and returns the construction that reproduces the stored value, or nothing.

```python
>>> from saveformat.integrity import identify_scheme
>>> identify_scheme(payload, stored_digest, candidate_salts=[b"example-salt"])
SaltedDigest(algorithm='md5', salt=b'example-salt', append=True, hex_output=False)
```

Every scheme found in this corpus is a digest with a constant salt, or a plain checksum. None is a
message authentication code, because the salt is compiled into the application. They are
tamper-evident, not tamper-resistant, and the module documents them that way — an `Hmac` class sits
alongside them so the difference is visible in the type system rather than only in prose.

## Container shapes

Full write-ups in [docs/case-studies.md](docs/case-studies.md).

| Profile | Layering | Integrity |
| --- | --- | --- |
| `gzip-over-xor` | gzip &rarr; single-byte XOR &rarr; JSON | none at all |
| `offset-xor-gzip` | position-dependent XOR &rarr; gzip &rarr; JSON | none in the container |
| `vendor-header-aes` | magic &rarr; header &rarr; AES-256-CBC &rarr; protobuf | salted digest over the plaintext |
| `json-envelope-digest` | JSON envelope &rarr; JSON | salted digest over the serialised bytes |
| `klei-lua` | magic &rarr; base64 &rarr; header &rarr; zlib &rarr; Lua | size and checksum in the header |
| `crc32-suffix` | deflate &rarr; payload, CRC32 suffix | CRC32 |

Two of the six are unusual enough to be worth a look on their own.

`gzip-over-xor` applies its obfuscation *before* compression, so the file presents as an ordinary
gzip stream and the XOR is invisible until it is inflated. Anyone assuming the usual
`XOR(gzip(json))` ordering inflates it, gets bytes that are not JSON, and concludes the payload is
encrypted.

`json-envelope-digest` has a trap that is not cryptographic at all. The digest covers the exact
serialised bytes, so a round-trip has to reproduce them precisely — and JSON serialisation is not
canonical across languages. Python keeps `1.0` a float and writes `1.0`; JavaScript parses it to
`1` and writes `1`. The value is unchanged, the bytes are not, and the file is rejected with no
indication of why.

## Layout

```
saveformat/codec.py         Invertible layers: magic, header, base64, zlib, gzip, XOR variants
saveformat/integrity.py     Checksum and digest schemes, and recovery of which one was used
saveformat/analysis.py      Entropy, signatures, index of coincidence, inflate attempts
saveformat/keyrecovery.py   Repeating-key XOR recovery from ciphertext
saveformat/formats/         The documented container shapes, as compositions of layers
docs/case-studies.md        How each format was worked out
```

A format is a list of layers rather than a bespoke parser, so encoding is decoding reversed and
the two cannot drift apart. Every layer round-trips under test.

## Limitations

- **The plaintext must not be periodic.** Key-length analysis reads periodicity out of the
  ciphertext, and a plaintext that repeats contributes a second periodicity that is
  indistinguishable from the first. Asserted in `TestLimitations`, not assumed.
- **Key recovery searches up to 40 bytes** by default. Beyond that it reports failure; it does not
  guess.
- **Compressed and encrypted input are declined,** not guessed at. Entropy alone cannot separate
  them, and neither is a byte-wise transform of text.
- **No AES implementation is included.** The profile that needs it describes the container and
  takes the key as an argument; supplying a cipher for your own file is left to the caller.
- **The Lua payload is not parsed,** only extracted. A Lua table literal needs a real parser for
  unquoted keys, single-quoted strings and `[1]=` indices.
- **`identify_scheme` covers the small construction space these formats use.** A scheme outside
  it returns nothing. That is the safe direction to fail in, and still a failure.
