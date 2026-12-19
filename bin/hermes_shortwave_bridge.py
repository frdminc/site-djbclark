#!/usr/bin/env python3
"""Transfer a Shortwave snapshot and prove target-side activation.

The receiver runs as the target Hermes user through a dedicated SSH
authorized_keys forced command. The surrounding key configuration establishes
the identity. The transfer request cannot select an identity, path, or run.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import socket
import stat
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any


SOURCE_HOST = "bigmac"
TARGET_HOST = "vps-hub"
PRINCIPAL = "bigmac-shortwave-bridge"
RECEIVER = "hermes-shortwave-bridge-receiver"
DELIVERY_KIND = "hermes-shortwave-bridge-delivery"
SET_KIND = "hermes-shortwave-bridge-delivery-set"
MAX_PAYLOAD = 16 * 1024 * 1024
MAX_REQUEST = 24 * 1024 * 1024
MAX_RECORD = 1024 * 1024
GENERATION = re.compile(r"[0-9]{20}")
IDENTIFIER = re.compile(r"[0-9a-f]{32}")
MANIFEST_FIELDS = {
    "run_id",
    "transfer_id",
    "bridge_generated_at_utc",
    "payload_sha256",
}
RECEIPT_FIELDS = {
    "schema_version",
    "kind",
    "producer",
    "producer_sha256",
    "run_id",
    "delivery_id",
    "generation_id",
    "source_host",
    "target_host",
    "authenticated_principal",
    "bridge_generated_at_utc",
    "source_snapshot_received_at_utc",
    "source_collection_status",
    "target_received_at_utc",
    "activated_at_utc",
    "payload_sha256",
    "manifest_sha256",
    "target_readback_sha256",
    "current_pointer_generation",
    "previous_generation_id",
    "receipt_sha256",
}


def canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def seal(body: dict[str, Any]) -> dict[str, Any]:
    return {**body, "receipt_sha256": sha256(canonical(body))}


def valid_seal(value: Any) -> bool:
    return isinstance(value, dict) and value.get("receipt_sha256") == sha256(
        canonical(
            {key: field for key, field in value.items() if key != "receipt_sha256"}
        )
    )


def utc(value: Any) -> dt.datetime:
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)",
        value,
    ):
        raise ValueError("invalid UTC evidence timestamp")
    return dt.datetime.fromisoformat(
        value.removesuffix("Z") + "+00:00" if value.endswith("Z") else value
    )


def now() -> str:
    return (
        dt.datetime.now(dt.timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def _secure_stat(info: os.stat_result, mode: int, path: Path) -> None:
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != mode:
        raise ValueError(
            f"{path.name} must be owned by the receiver and have mode {mode:04o}"
        )


def _secure_dir(path: Path) -> None:
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError(f"{path.name} must be a directory")
    _secure_stat(info, 0o700, path)


def _secure_read(path: Path, limit: int = MAX_RECORD) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit or info.st_nlink != 1:
            raise ValueError(f"{path.name} must be a bounded regular file")
        _secure_stat(info, 0o600, path)
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError(f"{path.name} exceeds its size limit")
        return data


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _object(data: bytes) -> dict[str, Any]:
    value = json.loads(data, object_pairs_hook=_unique_pairs)
    if not isinstance(value, dict):
        raise ValueError("expected a JSON object")
    return value


def read_evidence(path: Path) -> dict[str, Any]:
    _secure_dir(path.parent)
    return _object(_secure_read(path))


def _sync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _publish(path: Path, data: bytes, *, replace: bool = False) -> None:
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as staged:
        temporary = Path(staged.name)
        try:
            staged.write(data)
            staged.flush()
            os.fsync(staged.fileno())
            if replace:
                temporary.replace(path)
            else:
                os.link(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)
    _sync_dir(path.parent)


def _activation(path: Path, run: str) -> str:
    ready = _object(_secure_read(path))
    after = ready.get("after")
    if (
        not valid_seal(ready)
        or ready.get("run_id") != run
        or ready.get("hostname") != TARGET_HOST
        or ready.get("mode") != "gateway-ready"
        or ready.get("ok") is not True
        or not isinstance(after, dict)
        or after.get("target") != "hermes-gateway.service"
        or after.get("running") is not True
        or after.get("held") is not False
        or after.get("loop_tick_ready") is not True
    ):
        raise ValueError("missing sealed, run-bound gateway readiness evidence")
    boundary = after.get("captured_at_utc")
    utc(boundary)
    return boundary


def _snapshot_timestamp(payload: bytes) -> str:
    value = _object(payload).get("received_at")
    if not isinstance(value, str):
        raise ValueError("source snapshot is missing received_at")
    parsed = dt.datetime.fromisoformat(
        value.removesuffix("Z") + "+00:00" if value.endswith("Z") else value
    )
    if parsed.utcoffset() is None:
        raise ValueError("source snapshot received_at must carry a time zone")
    return parsed.astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z")


def package(path: Path, run: str) -> dict[str, Any]:
    with path.open("rb") as stream:
        payload = stream.read(MAX_PAYLOAD + 1)
    if len(payload) > MAX_PAYLOAD:
        raise ValueError("snapshot exceeds transfer limit")
    _snapshot_timestamp(payload)
    return {
        "manifest": {
            "run_id": run,
            "transfer_id": uuid.uuid4().hex,
            "bridge_generated_at_utc": now(),
            "payload_sha256": sha256(payload),
        },
        "payload_base64": base64.b64encode(payload).decode("ascii"),
    }


def _pointer(root: Path) -> str | None:
    try:
        value = _secure_read(root / "current").decode().strip()
    except FileNotFoundError:
        return None
    if not GENERATION.fullmatch(value):
        raise ValueError("current generation pointer is malformed")
    return value


def _manifest(root: Path, generation: str) -> tuple[dict[str, Any], bytes, bytes]:
    directory = root / "generations" / generation
    _secure_dir(directory)
    if {entry.name for entry in directory.iterdir()} != {
        "manifest.json",
        "latest.json",
    }:
        raise ValueError("unexpected member in Shortwave generation")
    manifest_bytes = _secure_read(directory / "manifest.json")
    manifest = _object(manifest_bytes)
    if (
        set(manifest) != MANIFEST_FIELDS
        or not isinstance(manifest["transfer_id"], str)
        or not IDENTIFIER.fullmatch(manifest["transfer_id"])
    ):
        raise ValueError("invalid persisted generation manifest")
    return (
        manifest,
        manifest_bytes,
        _secure_read(directory / "latest.json", MAX_PAYLOAD),
    )


def receive(
    root: Path, run: str, activation: str, request: dict[str, Any]
) -> dict[str, Any]:
    _secure_dir(root)
    if set(request) != {"manifest", "payload_base64"} or not isinstance(
        request["manifest"], dict
    ):
        raise ValueError("transfer must contain the snapshot and manifest")
    manifest = request["manifest"]
    if set(manifest) != MANIFEST_FIELDS or manifest["run_id"] != run:
        raise ValueError("transfer manifest does not match the rollout run")
    transfer_id = manifest["transfer_id"]
    if not isinstance(transfer_id, str) or not IDENTIFIER.fullmatch(transfer_id):
        raise ValueError("invalid transfer identifier")
    payload = base64.b64decode(request["payload_base64"], validate=True)
    payload_sha = sha256(payload)
    if (
        not payload
        or len(payload) > MAX_PAYLOAD
        or payload_sha != manifest["payload_sha256"]
    ):
        raise ValueError("invalid snapshot size or digest")
    source_timestamp = _snapshot_timestamp(payload)
    if utc(source_timestamp) > utc(manifest["bridge_generated_at_utc"]):
        raise ValueError("source snapshot is newer than its transfer package")

    lock_fd = os.open(
        root / ".receiver.lock", os.O_NOFOLLOW | os.O_CREAT | os.O_RDWR, 0o600
    )
    with os.fdopen(lock_fd, "rb") as lock:
        lock_stat = os.fstat(lock.fileno())
        if not stat.S_ISREG(lock_stat.st_mode):
            raise ValueError("receiver lock must be a regular file")
        _secure_stat(lock_stat, 0o600, root / ".receiver.lock")
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        received_at = now()
        if (
            not utc(activation)
            <= utc(manifest["bridge_generated_at_utc"])
            <= utc(received_at)
        ):
            raise ValueError(
                "transfer generation is outside the post-activation window"
            )
        for directory in (root / "receipts", root / "generations"):
            directory.mkdir(mode=0o700, exist_ok=True)
            _secure_dir(directory)
        existing = _target_receipts(root, run, activation, captured_at=now())
        if existing and utc(received_at) <= utc(existing[-1]["target_received_at_utc"]):
            raise ValueError("target receipt time did not advance")
        seen_transfers = {
            _manifest(root, receipt["generation_id"])[0]["transfer_id"]
            for receipt in existing
        }
        if transfer_id in seen_transfers:
            raise ValueError("transfer was already received")
        previous = _pointer(root)
        generation = f"{time.time_ns():020d}"
        if previous is not None and generation <= previous:
            raise ValueError("target clock did not advance beyond previous generation")
        directory = root / "generations" / generation
        directory.mkdir(mode=0o700)
        receipt_path = root / "receipts" / f"{generation}.json"
        try:
            _sync_dir(directory.parent)
            manifest_bytes = canonical(manifest)
            _publish(directory / "latest.json", payload)
            _publish(directory / "manifest.json", manifest_bytes)
            _publish(root / "current", (generation + "\n").encode(), replace=True)
            readback = _pointer(root)
            _, target_manifest, target_payload = _manifest(root, generation)
            if (
                readback != generation
                or sha256(target_payload) != payload_sha
                or target_manifest != manifest_bytes
            ):
                raise ValueError("target generation did not verify after activation")
            activated_at = now()
            if utc(activated_at) < utc(received_at) or (
                existing and utc(activated_at) <= utc(existing[-1]["activated_at_utc"])
            ):
                raise ValueError("target clock moved backward during activation")
            receipt = seal(
                {
                    "schema_version": 1,
                    "kind": DELIVERY_KIND,
                    "producer": RECEIVER,
                    "producer_sha256": sha256(Path(__file__).read_bytes()),
                    "run_id": run,
                    "delivery_id": uuid.uuid4().hex,
                    "generation_id": generation,
                    "source_host": SOURCE_HOST,
                    "target_host": TARGET_HOST,
                    "authenticated_principal": PRINCIPAL,
                    "bridge_generated_at_utc": manifest["bridge_generated_at_utc"],
                    "source_snapshot_received_at_utc": source_timestamp,
                    "source_collection_status": "baseline_red",
                    "target_received_at_utc": received_at,
                    "activated_at_utc": activated_at,
                    "payload_sha256": payload_sha,
                    "manifest_sha256": sha256(target_manifest),
                    "target_readback_sha256": sha256(target_payload),
                    "current_pointer_generation": readback,
                    "previous_generation_id": previous,
                }
            )
            _publish(receipt_path, canonical(receipt))
            return receipt
        except (OSError, ValueError):
            if not receipt_path.exists():
                if _pointer(root) == generation:
                    if previous is None:
                        (root / "current").unlink()
                        _sync_dir(root)
                    else:
                        _publish(
                            root / "current", (previous + "\n").encode(), replace=True
                        )
                for filename in ("manifest.json", "latest.json"):
                    (directory / filename).unlink(missing_ok=True)
                directory.rmdir()
                _sync_dir(directory.parent)
            raise


def _target_receipts(
    root: Path, run: str, activation: str, captured_at: str
) -> list[dict[str, Any]]:
    _secure_dir(root)
    _secure_dir(root / "receipts")
    _secure_dir(root / "generations")
    receipts = []
    seen_deliveries: set[str] = set()
    seen_transfers: set[str] = set()
    previous = None
    prior_activated = None
    prior_received = None
    producer_sha = sha256(Path(__file__).read_bytes())

    for path in sorted((root / "receipts").iterdir()):
        generation = path.stem
        if path.suffix != ".json" or not GENERATION.fullmatch(generation):
            raise ValueError("unexpected entry in Shortwave receipt directory")
        receipt = _object(_secure_read(path))
        if set(receipt) != RECEIPT_FIELDS or not valid_seal(receipt):
            raise ValueError("invalid Shortwave receipt schema or seal")
        delivery = receipt["delivery_id"]
        if (
            receipt["schema_version"] != 1
            or receipt["kind"] != DELIVERY_KIND
            or receipt["producer"] != RECEIVER
            or receipt["producer_sha256"] != producer_sha
            or receipt["run_id"] != run
            or receipt["source_host"] != SOURCE_HOST
            or receipt["target_host"] != TARGET_HOST
            or receipt["authenticated_principal"] != PRINCIPAL
            or receipt["generation_id"] != generation
            or receipt["current_pointer_generation"] != generation
            or receipt["previous_generation_id"] != previous
            or not isinstance(delivery, str)
            or not IDENTIFIER.fullmatch(delivery)
            or delivery in seen_deliveries
            or receipt["source_collection_status"] != "baseline_red"
        ):
            raise ValueError(
                "Shortwave receipt does not match the receiver identity or generation sequence"
            )
        generated = utc(receipt["bridge_generated_at_utc"])
        received = utc(receipt["target_received_at_utc"])
        activated = utc(receipt["activated_at_utc"])
        if (
            not utc(activation)
            <= generated
            <= received
            <= activated
            <= utc(captured_at)
            or (prior_activated is not None and activated <= prior_activated)
            or (prior_received is not None and received <= prior_received)
            or utc(receipt["source_snapshot_received_at_utc"]) > generated
        ):
            raise ValueError(
                "Shortwave receipt timestamps do not match the cutover evidence window"
            )
        manifest, manifest_bytes, payload = _manifest(root, generation)
        payload_sha = sha256(payload)
        if (
            manifest["transfer_id"] in seen_transfers
            or manifest["run_id"] != run
            or manifest["bridge_generated_at_utc"] != receipt["bridge_generated_at_utc"]
            or manifest["payload_sha256"] != payload_sha
            or receipt["payload_sha256"] != payload_sha
            or receipt["target_readback_sha256"] != payload_sha
            or receipt["manifest_sha256"] != sha256(manifest_bytes)
            or receipt["source_snapshot_received_at_utc"]
            != _snapshot_timestamp(payload)
        ):
            raise ValueError("Shortwave target generation does not match its receipt")
        seen_deliveries.add(delivery)
        seen_transfers.add(manifest["transfer_id"])
        receipts.append(receipt)
        previous, prior_activated, prior_received = generation, activated, received
    if _pointer(root) != previous or {
        entry.name for entry in (root / "generations").iterdir()
    } != {receipt["generation_id"] for receipt in receipts}:
        raise ValueError(
            "Shortwave current pointer or generation directory differs from the receipt set"
        )
    return receipts


def evidence(root: Path, run: str, activation: str, captured_at: str) -> dict[str, Any]:
    receipts = _target_receipts(root, run, activation, captured_at)
    if len(receipts) < 2:
        raise ValueError("two Shortwave receiver activations are required")
    return seal(
        {
            "schema_version": 1,
            "kind": SET_KIND,
            "run_id": run,
            "cutover_started_at_utc": activation,
            "captured_at_utc": captured_at,
            "receipt_files": [
                f"{receipt['generation_id']}.json" for receipt in receipts
            ],
            "receipts": receipts,
        }
    )


def main() -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    source = commands.add_parser("package")
    source.add_argument("--snapshot", type=Path, required=True)
    source.add_argument("--run-id", required=True)
    for command in ("receive", "evidence"):
        target = commands.add_parser(command)
        target.add_argument("--root", type=Path, required=True)
        target.add_argument("--run-id", required=True)
        target.add_argument("--activation", type=Path, required=True)
    args = parser.parse_args()
    try:
        if not args.run_id.strip():
            raise ValueError("rollout run ID is required")
        if args.command == "package":
            result = package(args.snapshot, args.run_id)
        else:
            if socket.gethostname().split(".")[0] != TARGET_HOST:
                raise ValueError(f"{args.command} must run on {TARGET_HOST}")
            activation = _activation(args.activation, args.run_id)
            if args.command == "receive":
                if os.environ.get(
                    "SSH_ORIGINAL_COMMAND"
                ) != "hermes-shortwave-delivery" or not os.environ.get(
                    "SSH_CONNECTION"
                ):
                    raise ValueError(
                        "receiver requires the dedicated SSH forced command"
                    )
                data = sys.stdin.buffer.read(MAX_REQUEST + 1)
                if len(data) > MAX_REQUEST:
                    raise ValueError("requested snapshot exceeds transfer limit")
                result = receive(args.root, args.run_id, activation, _object(data))
            else:
                result = evidence(args.root, args.run_id, activation, now())
        print(canonical(result).decode())
        return 0
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        print(f"hermes-shortwave-bridge: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
