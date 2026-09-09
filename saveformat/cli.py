"""Command line entry point.

saveformat inspect FILE            entropy, signature and what the bytes suggest
saveformat strings FILE            printable runs
saveformat recover-xor FILE        recover a repeating-key XOR from ciphertext alone
saveformat profiles                list the documented container shapes
saveformat decode FILE --profile P decode a file with a named profile
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from saveformat.analysis import find_embedded, inspect, strings, try_inflate
from saveformat.codec import CodecError
from saveformat.formats import get_profile, list_profiles
from saveformat.keyrecovery import analyse


def cmd_inspect(args: argparse.Namespace) -> int:
    data = args.path.read_bytes()
    report = inspect(data)
    if args.json:
        print(
            json.dumps(
                {
                    "size": report.size,
                    "entropy": round(report.entropy, 4),
                    "signature": report.signature,
                    "printable_ratio": round(report.printable_ratio, 4),
                    "looks_like": report.looks_like,
                    "notes": report.notes,
                },
                indent=2,
            )
        )
        return 0

    print(f"{args.path.name}: {report.size} bytes")
    print(f"  entropy         {report.entropy:.4f} bits/byte")
    print(f"  printable       {report.printable_ratio:.1%}")
    print(f"  signature       {report.signature or 'none at offset 0'}")
    print(f"  assessment      {report.looks_like}")
    for note in report.notes:
        print(f"  note            {note}")

    embedded = [e for e in find_embedded(data) if e[0] != 0]
    for offset, label in embedded[:5]:
        print(f"  embedded        {label} at offset {offset}")

    inflated = try_inflate(data)
    if inflated is not None:
        inner = inspect(inflated)
        print(f"  inflates to     {len(inflated)} bytes, {inner.looks_like}")
        for note in inner.notes:
            print(f"    note          {note}")
    return 0


def cmd_strings(args: argparse.Namespace) -> int:
    for value in strings(args.path.read_bytes(), args.minimum):
        print(value)
    return 0


def cmd_recover_xor(args: argparse.Namespace) -> int:
    result = analyse(args.path.read_bytes(), args.max_length)
    if not result.get("key_length"):
        print(f"error: {result.get('reason')}", file=sys.stderr)
        return 1
    print(f"key length      {result['key_length']}")
    print(f"key             {result['key']!r}")
    print(f"key (hex)       {result['key'].hex()}")
    print(f"plausible       {result['recovered']}")
    print(f"reasoning       {result['note']}")
    print(
        "candidates      " + ", ".join(f"{c.length}:{c.score:.4f}" for c in result["top_lengths"])
    )
    return 0 if result["recovered"] else 1


def cmd_profiles(args: argparse.Namespace) -> int:
    for profile in list_profiles():
        print(f"{profile.key}")
        print(f"  {profile.title}")
        print(f"  layers     {profile.layers}")
        print(f"  payload    {profile.payload}")
        print(f"  integrity  {profile.integrity}")
        if profile.needs_key:
            print("  note       requires a key you supply; none is committed in this repository")
        print()
    return 0


def cmd_decode(args: argparse.Namespace) -> int:
    profile = get_profile(args.profile)
    if profile.needs_key and not args.key:
        print(
            f"error: profile {profile.key!r} needs --key (hex). No key is shipped with this "
            f"repository; supply one for a file you own.",
            file=sys.stderr,
        )
        return 2
    try:
        pipeline = profile.build(bytes.fromhex(args.key)) if args.key else profile.build()
        decoded = pipeline.decode(args.path.read_bytes())
    except CodecError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    if args.output:
        args.output.write_bytes(decoded)
        print(f"wrote {args.output} ({len(decoded)} bytes)")
    else:
        sys.stdout.buffer.write(decoded)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="saveformat", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("inspect", help="entropy, signature and assessment")
    p.add_argument("path", type=Path)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_inspect)

    p = sub.add_parser("strings", help="printable runs")
    p.add_argument("path", type=Path)
    p.add_argument("-n", "--minimum", type=int, default=6)
    p.set_defaults(func=cmd_strings)

    p = sub.add_parser("recover-xor", help="recover a repeating-key XOR from ciphertext")
    p.add_argument("path", type=Path)
    p.add_argument("--max-length", type=int, default=40)
    p.set_defaults(func=cmd_recover_xor)

    p = sub.add_parser("profiles", help="list documented container shapes")
    p.set_defaults(func=cmd_profiles, path=None)

    p = sub.add_parser("decode", help="decode a file with a named profile")
    p.add_argument("path", type=Path)
    p.add_argument("--profile", required=True)
    p.add_argument("--key", help="hex-encoded key, for profiles that need one")
    p.add_argument("-o", "--output", type=Path)
    p.set_defaults(func=cmd_decode)

    args = parser.parse_args(argv)
    if getattr(args, "path", None) is not None and not args.path.exists():
        print(f"error: {args.path} does not exist", file=sys.stderr)
        return 2
    try:
        return args.func(args)
    except KeyError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
