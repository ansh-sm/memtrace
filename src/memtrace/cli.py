import argparse
import sys
from pathlib import Path

from memtrace.verify import verify_log


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="memtrace",
        description="Local research tools for provenance and taint tracking in agent memory.",
    )
    commands = parser.add_subparsers(dest="command")
    verify = commands.add_parser("verify", help="verify a provenance log")
    verify.add_argument("log", type=Path, help="path to the provenance JSONL log")
    verify.add_argument("--log-id", required=True, help="expected log identity")
    verify.add_argument(
        "--public-key", required=True, help="trusted Ed25519 public key in hex"
    )
    verify.add_argument(
        "--checkpoints", type=Path, help="operator-retained checkpoint directory"
    )
    args = parser.parse_args()
    if args.command is None:
        parser.print_help()
        return 0

    try:
        result = verify_log(
            args.log,
            log_id=args.log_id,
            public_key=args.public_key,
            checkpoints=args.checkpoints,
        )
    except (OSError, ValueError) as exc:
        print(f"Verification failed: {exc}", file=sys.stderr)
        return 1
    print(f"Verified {result.entries} entries. Head: {result.head_hash or 'empty'}")
    if result.checkpoint_seq is None:
        print("Internal consistency only. No trusted checkpoint supplied.")
    else:
        print(
            f"Checkpoint verified at seq {result.checkpoint_seq}. "
            f"Unanchored entries: {result.entries - result.checkpoint_seq}."
        )
    return 0
