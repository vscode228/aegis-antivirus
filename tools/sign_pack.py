"""Sign an Aegis signature pack with the release Ed25519 key.

Usage:
    python tools/sign_pack.py payload.json -o pack.json --key-file key.txt
    python tools/sign_pack.py --generate-key

The private key is never committed.  The matching public key lives in
``signatures/trusted_keys.json``.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from aegis import ed25519, packs  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("payload", nargs="?", help="pack payload JSON")
    parser.add_argument("-o", "--output", help="signed pack path")
    parser.add_argument("--key-file", default=os.environ.get("AEGIS_SIGNING_KEY_FILE", ""))
    parser.add_argument("--key-hex", default=os.environ.get("AEGIS_SIGNING_KEY", ""))
    parser.add_argument("--generate-key", action="store_true")
    args = parser.parse_args()

    if args.generate_key:
        seed = secrets.token_bytes(32)
        print(f"private_key={seed.hex()}")
        print(f"public_key={ed25519.public_key(seed).hex()}")
        return 0

    if not args.payload:
        parser.error("payload is required unless --generate-key is used")
    seed_hex = args.key_hex
    if not seed_hex and args.key_file:
        seed_hex = Path(args.key_file).read_text(encoding="ascii").strip()
    if not seed_hex:
        parser.error("provide --key-file or --key-hex")
    try:
        seed = bytes.fromhex(seed_hex)
    except ValueError:
        parser.error("signing key must be hex")
    payload = json.loads(Path(args.payload).read_text(encoding="utf-8-sig"))
    signed = packs.build_pack(payload, seed)
    output = Path(args.output or "pack-signed.json")
    output.write_text(json.dumps(signed, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"signed pack: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
