import argparse


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="memtrace",
        description="Local research tools for provenance and taint tracking in agent memory.",
    )
    parser.parse_args()
    parser.print_help()
    return 0
