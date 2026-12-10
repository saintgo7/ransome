"""python3 -m sim.synth 진입점."""
import argparse
import sys

from .core import load_spec, write_runs


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="python3 -m sim.synth",
        description="디스크를 건드리지 않고 C1 사건 기록을 합성한다",
    )
    parser.add_argument("--out", required=True)
    parser.add_argument("--spec", action="append", required=True)
    parser.add_argument("--runs", type=int, required=True)
    parser.add_argument("--seed", type=int, default=0)
    args = parser.parse_args(argv)
    if args.runs < 0:
        parser.error("--runs 는 음수가 될 수 없습니다")
    try:
        specs = [load_spec(path) for path in args.spec]
        write_runs(args.out, specs, args.runs, args.seed)
    except (OSError, ValueError) as exc:
        print("synth: %s" % (exc,), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
