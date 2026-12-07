"""Build the Lambda bundle in build/lambda/ (Terraform zips that folder).

Installs lambdas/requirements.txt as Linux x86_64 / Python 3.12 wheels, so it works from
Windows or macOS too, then copies the function code next to them.

    python scripts/build_lambda.py
"""

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "lambdas"
OUT = ROOT / "build" / "lambda"


def main():
    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True)
    subprocess.run(
        [
            sys.executable, "-m", "pip", "install",
            "--quiet", "--disable-pip-version-check",
            "--requirement", str(SRC / "requirements.txt"),
            "--target", str(OUT),
            "--platform", "manylinux2014_x86_64",
            "--implementation", "cp",
            "--python-version", "3.12",
            "--only-binary=:all:",
            "--upgrade",
        ],
        check=True,
    )
    for path in SRC.glob("*.py"):
        shutil.copy2(path, OUT / path.name)
    for junk in list(OUT.rglob("__pycache__")) + list(OUT.glob("bin")):
        shutil.rmtree(junk, ignore_errors=True)
    print(f"Lambda bundle ready in {OUT}")


if __name__ == "__main__":
    main()
