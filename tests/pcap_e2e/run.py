#!/usr/bin/env python3
"""pcap spool e2e runner. Run with: python3 -I tests/pcap_e2e/run.py [--list] [--case NAME ...]"""
import argparse
import json
import os
import sys
import time
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import rig  # noqa: E402
import cases  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", action="append", default=[], help="case name (repeatable, prefix match with *)")
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--keep-going", action="store_true", default=True)
    args = parser.parse_args()

    registry = cases.REGISTRY
    if args.list:
        for index, (name, _fn, doc) in enumerate(registry):
            print(f"{index:3d}  {name:44s} {doc}")
        return 0
    selected = []
    for index, (name, fn, doc) in enumerate(registry):
        if not args.case or any(name == want or (want.endswith("*") and name.startswith(want[:-1])) for want in args.case):
            selected.append((index, name, fn, doc))
    unknown = [want for want in args.case if not any(n == want or (want.endswith("*") and n.startswith(want[:-1])) for n, _f, _d in registry)]
    if unknown:
        print(f"unknown case(s): {unknown}", file=sys.stderr)
        return 2

    run_dir = rig.prepare_run_dir()
    print(f"run directory: {run_dir}")
    results = []
    for index, name, fn, doc in selected:
        ctx = rig.Ctx(run_dir, name, index)
        started = time.time()
        status, reason = "PASS", ""
        try:
            fn(ctx)
            failed = [c for c in ctx.checks if not c.ok]
            if not ctx.checks:
                status, reason = "FAIL", "case executed no checks"
            elif failed:
                status = "FAIL"
                reason = "; ".join(c.name for c in failed[:3])
        except rig.Skipped as skipped:
            status, reason = "SKIPPED", str(skipped)
        except Exception as error:  # noqa: BLE001
            status, reason = "FAIL", f"exception: {error!r}"
            ctx.note(traceback.format_exc())
        finally:
            ctx.stop_wire_capture() if ctx._capture else None
            ctx.cleanup()
        results.append({"case": name, "status": status, "reason": reason, "seconds": round(time.time() - started, 1),
                        "checks": [{"name": c.name, "ok": c.ok, "detail": c.detail} for c in ctx.checks],
                        "notes": ctx.notes})
        print(f"[{status:7s}] {name}  ({results[-1]['seconds']}s) {reason}")
        for check in ctx.checks:
            mark = "ok " if check.ok else "BAD"
            print(f"      {mark} {check.name}")
            if not check.ok and check.detail:
                for line in check.detail.splitlines():
                    print(f"          {line}")
        for note in ctx.notes:
            print(f"      note: {note}")
        with open(os.path.join(run_dir, "results.json"), "w") as handle:
            json.dump(results, handle, indent=1)

    print("\n=== summary ===")
    for entry in results:
        print(f"{entry['status']:8s} {entry['case']:44s} {entry['reason']}")
    counts = {s: sum(1 for e in results if e["status"] == s) for s in ("PASS", "FAIL", "SKIPPED")}
    print(f"\n{counts['PASS']} pass, {counts['FAIL']} fail, {counts['SKIPPED']} skipped   (artifacts: {run_dir})")
    return 1 if counts["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
