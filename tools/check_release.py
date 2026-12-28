"""Refuses a release whose version or changelog is not ready.

usage: check_release.py VERSION [--dated]
"""

import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).parent.parent


def problems(version: str, cargo: str, changelog: str, dated: bool) -> list[str]:
    found = []
    actual = tomllib.loads(cargo)["workspace"]["package"]["version"]
    if version != actual:
        found.append(f"asked to release {version!r}, but Cargo.toml says {actual!r}")
    heading = re.search(rf"^## {re.escape(actual)} - (.+)$", changelog, re.MULTILINE)
    if heading is None:
        found.append(f"CHANGELOG.md has no section for {actual}")
    elif dated and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", heading[1]):
        found.append(f"CHANGELOG.md calls {actual} {heading[1]!r}: put the release date there first")
    return found


def main() -> int:
    arguments = [argument for argument in sys.argv[1:] if argument != "--dated"]
    if len(arguments) != 1:
        sys.exit(__doc__)
    found = problems(
        arguments[0],
        (ROOT / "Cargo.toml").read_text(encoding="utf8"),
        (ROOT / "CHANGELOG.md").read_text(encoding="utf8"),
        "--dated" in sys.argv[1:],
    )
    for problem in found:
        print(problem, file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
