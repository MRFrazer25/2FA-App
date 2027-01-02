"""Copy the license texts of everything in the Windows build into one folder."""
import importlib.metadata as metadata
import re
import shutil
import sys
from pathlib import Path

from packaging.requirements import Requirement

ROOT = Path(__file__).resolve().parent.parent
LICENSE_NAME = re.compile(r"licen[sc]e|copying|notice", re.IGNORECASE)


def runtime_packages():
    """Names of the packages in requirements.txt and everything they need."""
    lines = (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
    queue = [Requirement(line) for line in lines if line.strip() and not line.startswith("#")]
    found = {}
    while queue:
        requirement = queue.pop()
        if requirement.marker and not requirement.marker.evaluate({"extra": ""}):
            continue
        package = metadata.distribution(requirement.name)
        name = package.metadata["Name"]
        if name not in found:
            found[name] = package
            queue += [Requirement(text) for text in package.requires or []]
    # PyInstaller adds its bootloader to the exe and pulls in setuptools.
    for name in ("pyinstaller", "setuptools"):
        found[name] = metadata.distribution(name)
    return found


def main(target):
    target.mkdir(parents=True)
    shutil.copy(ROOT / "LICENSE", target / "2FA-App.txt")
    shutil.copy(Path(sys.base_prefix) / "LICENSE.txt", target / "Python.txt")
    for name, package in sorted(runtime_packages().items()):
        files = [f for f in package.files or [] if ".dist-info" in f.parts[0] and LICENSE_NAME.search(f.name)]
        if not files:
            sys.exit(f"No license text found for {name}")
        for file in files:
            copy = target / name / Path(*file.parts[1:])
            copy.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(package.locate_file(file), copy)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
