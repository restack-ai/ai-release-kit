"""Check the installed Syft against mixed Python and npm metadata."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    package = {"name": "local-example", "version": "1.0.0", "license": "MIT"}
    lock = {**package, "lockfileVersion": 3, "packages": {
        "": {**package, "dependencies": {"example-ui": "0.0.1"}},
        "node_modules/example-ui": {"version": "0.0.1", "license": "MIT"},
    }}
    expected = {"pkg:pypi/kit-linear@0.4.0", "pkg:npm/local-example@1.0.0",
                "pkg:npm/example-ui@0.0.1"}
    with tempfile.TemporaryDirectory() as temp:
        output = Path(temp)
        target = output / "runtime"
        shutil.copytree(ROOT / "examples/linear/payload/runtime", target)
        (target / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
        subprocess.run([sys.executable, "-m", "releasekit", "--out", output, "inventory", target],
                       env=dict(os.environ, SYFT_SELECT_CATALOGERS="python"), cwd=ROOT, check=True)
        packages = json.loads((output / "inventory/packages.json").read_bytes())
        observed = {item["purl"] for item in packages}
        if observed != expected:
            sys.exit(f"Unexpected mixed inventory: {sorted(observed)}")
    print("Verified Python and npm coverage with the installed Syft.")


if __name__ == "__main__":
    main()
