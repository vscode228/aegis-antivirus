"""Signed signature packs.

A pack is a small JSON document with a detached Ed25519 signature.  Installing
one writes a normal Aegis signature JSON file, imports its IOCs and never
executes anything from the pack.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import time
from pathlib import Path
from typing import Any, Iterable

from . import ed25519, paths

PACK_FORMAT = "aegis-pack/1"
TRUSTED_KEYS_PATH = paths.SIGNATURES_DIR / "trusted_keys.json"


class PackError(RuntimeError):
    """A pack is malformed, unsigned or signed by an unknown key."""


def canonical(payload: dict[str, Any]) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def load_trusted_keys(path: str | os.PathLike[str] | None = None) -> list[bytes]:
    target = Path(path or TRUSTED_KEYS_PATH)
    if not target.is_file():
        return []
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise PackError(f"cannot read trusted keys: {exc}") from exc
    keys: list[bytes] = []
    for item in data.get("keys", []):
        value = item.get("public_key") if isinstance(item, dict) else item
        try:
            key = bytes.fromhex(str(value))
        except (TypeError, ValueError):
            continue
        if len(key) == 32:
            keys.append(key)
    return keys


def verify_pack(
    pack: dict[str, Any], keys: Iterable[bytes] | None = None
) -> dict[str, Any]:
    if not isinstance(pack, dict):
        raise PackError("pack must be a JSON object")
    payload = pack.get("payload")
    signature_b64 = pack.get("signature", "")
    if not isinstance(payload, dict):
        raise PackError("pack has no payload")
    if payload.get("format") != PACK_FORMAT:
        raise PackError(f"unsupported pack format: {payload.get('format')!r}")
    try:
        signature = base64.b64decode(str(signature_b64), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise PackError("invalid pack signature encoding") from exc
    trusted = list(keys) if keys is not None else load_trusted_keys()
    if not trusted:
        raise PackError("no trusted signing keys are configured")
    message = canonical(payload)
    if not any(ed25519.verify(key, signature, message) for key in trusted):
        raise PackError("pack signature is not trusted")
    return payload


def build_pack(payload: dict[str, Any], seed: bytes) -> dict[str, Any]:
    if payload.get("format") != PACK_FORMAT:
        raise PackError("payload format must be aegis-pack/1")
    signature = ed25519.sign(seed, canonical(payload))
    return {
        "payload": payload,
        "signature": base64.b64encode(signature).decode("ascii"),
    }


def install_pack(
    pack: dict[str, Any],
    storage: Any,
    *,
    signatures_dir: str | os.PathLike[str] | None = None,
    keys: Iterable[bytes] | None = None,
) -> dict[str, Any]:
    payload = verify_pack(pack, keys)
    name = str(payload.get("name") or "external-pack").strip()
    version = str(payload.get("version") or time.strftime("%Y.%m.%d"))
    target_dir = Path(signatures_dir or paths.USER_SIGNATURES_DIR)
    target_dir.mkdir(parents=True, exist_ok=True)
    safe_name = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in name)
    target = target_dir / f"pack-{safe_name}-{version}.json"

    document = {
        "name": name,
        "version": 1,
        "updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "description": str(payload.get("description") or "Signed Aegis pack"),
        "hashes": payload.get("hashes") or {},
        "rules": payload.get("rules") or [],
    }
    temp = target.with_suffix(target.suffix + ".tmp")
    temp.write_text(
        json.dumps(document, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    os.replace(temp, target)

    iocs = list(payload.get("iocs") or [])
    if iocs and storage is not None:
        items = [
            (
                str(item.get("kind", "")),
                str(item.get("value", "")),
                str(item.get("note", "")),
            )
            for item in iocs
            if isinstance(item, dict)
        ]
        storage.replace_iocs(f"pack:{name}", items)
    if storage is not None:
        storage.set_feed_state(
            f"pack:{name}",
            count=len(iocs),
            status="ok",
            message=f"version {version}",
        )
        try:
            storage.log_event(
                f"Установлен подписанный пак {name} {version}", "success", "signatures"
            )
        except Exception:
            pass
    return {
        "name": name,
        "version": version,
        "path": str(target),
        "rules": len(document["rules"]),
        "hashes": sum(len(v) for v in document["hashes"].values() if isinstance(v, dict)),
        "iocs": len(iocs),
    }


def load_pack_file(path: str | os.PathLike[str]) -> dict[str, Any]:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise PackError(f"cannot read pack: {exc}") from exc
