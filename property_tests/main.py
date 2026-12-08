"""Property-test runner: collects PROPERTIES from test modules, runs each,
prints one result line per property and a passed/rejected/error summary.
Exit 0 when everything passes, 1 otherwise. No pytest dependency.

Usage:
    D:/Python314/python.exe property_tests/main.py            # all
    D:/Python314/python.exe property_tests/main.py sink       # by prefix
"""
import importlib
import sys
import time
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import harness

_MODULES = ["test_sink", "test_unicode", "test_codeblock", "test_exit_merge", "test_notify"]


def main(argv) -> int:
    prefix = argv[1] if len(argv) > 1 else ""
    props = []
    for mod_name in _MODULES:
        mod = importlib.import_module(mod_name)
        props.extend(harness.collect(mod))
    props = [p for p in props if p.name.lower().startswith(prefix.lower())]

    passed = rejected = errored = 0
    t0 = time.monotonic()
    for prop in props:
        try:
            prop.fn()
            passed += 1
            print(f"PASS  {prop.name}")
        except Exception as exc:  # noqa: BLE001 — runner must survive failures
            body = f"{type(exc).__name__}: {exc}"
            if "Falsified" in body or "Falsifying" in body:
                rejected += 1
                tag = "REJECT"
            else:
                errored += 1
                tag = "ERROR"
            print(f"{tag}  {prop.name}")
            line = str(exc).strip().splitlines()
            for ln in line[:6]:
                print(f"      {ln}")
            if tag == "ERROR" and len(line) > 6:
                print("      ... (full trace suppressed; rerun with -v for tb)")
                traceback.print_exc(limit=4)
    dt = time.monotonic() - t0
    print(f"\n{passed}/{len(props)} passed, {rejected} rejected, "
          f"{errored} errored in {dt:.1f}s")
    return 0 if (rejected == 0 and errored == 0) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
