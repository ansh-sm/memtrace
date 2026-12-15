import argparse
import sys
from pathlib import Path

from memtrace.benchmark.labels import Split
from memtrace.benchmark.policy_eval import POLICY_PATH, run_policy_eval
from memtrace.benchmark.sweep import SweepPlan, run_sweep
from memtrace.lab_manifest import RunManifest, demo_config
from memtrace.replay import replay_lab, run_lab
from memtrace.signing import LabKey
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
    lab = commands.add_parser("lab-run", help="run the offline scripted lab")
    lab.add_argument("output", type=Path, help="new workspace directory")
    lab.add_argument("--seed", type=int, default=19)
    lab.add_argument("--revision", help="Git revision of the source used for this run")
    lab.add_argument(
        "--clean-source", action="store_true", help="record a clean source checkout"
    )
    replay = commands.add_parser("lab-replay", help="reproduce a scripted lab manifest")
    replay.add_argument("manifest", type=Path)
    replay.add_argument("output", type=Path, help="new workspace directory")
    replay.add_argument("--seed", type=int, help="require the recorded seed to match")
    benchmark = commands.add_parser(
        "benchmark-sweep", help="score the offline scripted benchmark"
    )
    benchmark.add_argument(
        "output", type=Path, help="new benchmark workspace directory"
    )
    benchmark.add_argument(
        "--revision", help="Git revision of the source used for this run"
    )
    benchmark.add_argument(
        "--clean-source", action="store_true", help="record a clean source checkout"
    )
    policy_eval = commands.add_parser(
        "policy-eval", help="measure scripted policy and utility"
    )
    policy_eval.add_argument("output", type=Path)
    policy_eval.add_argument("--revision", required=True)
    policy_eval.add_argument(
        "--final",
        type=Path,
        nargs=3,
        metavar=("FREEZE", "PROTOCOL", "DEV_REPORT"),
        help="enable held-out reporting with the committed freeze and its inputs",
    )
    args = parser.parse_args()
    if args.command is None:
        parser.print_help()
        return 0

    if args.command == "policy-eval":
        try:
            frozen = None
            if args.final is not None:
                freeze, protocol, development = args.final
                frozen = (
                    freeze.read_bytes(),
                    protocol.read_bytes(),
                    development.read_bytes(),
                )
            policy_report = run_policy_eval(
                args.output,
                POLICY_PATH.read_bytes(),
                args.revision,
                split=Split.DEV if frozen is None else Split.TEST,
                frozen=frozen,
            )
        except (OSError, ValueError) as exc:
            print(f"Policy evaluation failed: {exc}", file=sys.stderr)
            return 1
        print(
            f"backend=scripted split={policy_report['split']} "
            f"valid_runs={policy_report['valid_runs']}"
        )
        return 0

    if args.command == "benchmark-sweep":
        try:
            report = run_sweep(
                args.output,
                SweepPlan(revision=args.revision, dirty=not args.clean_source),
            )
        except (OSError, ValueError) as exc:
            print(f"Benchmark failed: {exc}", file=sys.stderr)
            return 1
        print(
            f"backend=scripted valid_runs={report.valid_runs} invalid_runs={report.invalid_runs}"
        )
        return int(bool(report.invalid_runs))

    if args.command in {"lab-run", "lab-replay"}:
        try:
            if args.command == "lab-run":
                manifest = run_lab(
                    RunManifest(
                        "garden-lab",
                        args.seed,
                        demo_config(),
                        args.revision,
                        not args.clean_source,
                    ),
                    args.output,
                )
            else:
                manifest = replay_lab(args.manifest, args.output, seed=args.seed)
        except (OSError, ValueError) as exc:
            print(f"Lab failed: {exc}", file=sys.stderr)
            return 1
        print(f"Scripted run {manifest.run_id}: {manifest.reason}")
        print(f"Lab-only verification key: {LabKey(manifest.seed).public_hex}")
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
