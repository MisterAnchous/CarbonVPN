"""Run independent, isolated Chromium suites. Leave animation timing and real windows serial."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
SUITES = {
    "Test-UiFeatures.py": (),
    "Test-RoadmapUi.py": (),
    "Capture-Readme.py": ("--test-only",),
}


def check(name):
    print("Starting", name, flush=True)
    subprocess.run([sys.executable, ROOT / "scripts" / name, *SUITES[name]],
                   cwd=ROOT, check=True, timeout=600)
    print("Passed", name, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("suites", nargs="+", choices=SUITES)
    args = parser.parse_args()
    if args.suites not in [list(SUITES), list(SUITES)[:2]]:
        parser.error("Expected the complete CI or release suite")
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(check, args.suites))
