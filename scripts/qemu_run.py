"""Which guest the tools beside this file mean: --run, or the newest run directory. Imported by them."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run_directory(given=None):
    """`given`, or the newest run of this build tree (out/qemu/tree); from the device repository, of the UniXNU checkouts beside it."""
    if given:
        return Path(given).expanduser().resolve()
    runs = [run for place in [ROOT.parent / 'run', *ROOT.parent.glob('*/out/qemu/run')] for run in place.glob('2*') if run.is_dir()]
    if not runs:
        sys.exit('no guest has been started here (run-qemu.py); --run RUN_DIR names one elsewhere')
    return max(runs, key=lambda run: run.name)
