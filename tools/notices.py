"""Writes THIRD-PARTY-LICENSES.txt: the licences of the Rust crates inside the wheels.

Run `python tools/notices.py` after changing a dependency. `--check` only compares.
"""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent
OUTPUT = ROOT / "THIRD-PARTY-LICENSES.txt"
TARGETS = [
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
    "x86_64-pc-windows-msvc",
]
NAMES = ("LICENSE", "LICENCE", "COPYING", "NOTICE", "UNLICENSE", "COPYRIGHT")
INTRO = """\
The logsmelt wheels contain compiled code from the Rust standard library
(https://github.com/rust-lang/rust, MIT OR Apache-2.0) and from the crates below.
Where a crate offers a choice, any of its licences may be used.
"""


def bundled_crates() -> list[dict]:
    command = ["cargo", "metadata", "--format-version", "1", "--locked"]
    for target in TARGETS:
        command += ["--filter-platform", target]
    metadata = json.loads(subprocess.run(command, cwd=ROOT, check=True, stdout=subprocess.PIPE).stdout)
    packages = {package["id"]: package for package in metadata["packages"]}
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    todo = [key for key, package in packages.items() if package["name"] == "logsmelt-python"]
    seen = set()
    while todo:
        key = todo.pop()
        if key not in seen:
            seen.add(key)
            # Build and test dependencies are not part of the wheel.
            todo += [dep["pkg"] for dep in nodes[key]["deps"] if any(kind["kind"] is None for kind in dep["dep_kinds"])]
    crates = [packages[key] for key in seen if packages[key]["source"]]
    return sorted(crates, key=lambda crate: (crate["name"], crate["version"]))


def notices() -> str:
    crates, texts = [], {}
    for crate in bundled_crates():
        title = f"{crate['name']} {crate['version']}"
        crates.append(f"{title} ({crate['license']}) {crate['repository'] or ''}".rstrip())
        folder = Path(crate["manifest_path"]).parent
        for path in sorted(folder.iterdir(), key=lambda path: path.name):
            if path.is_file() and path.name.upper().startswith(NAMES):
                lines = path.read_text(encoding="utf8").splitlines()
                text = "\n".join(line.rstrip() for line in lines).strip("\n")
                texts.setdefault(text, []).append(title)
    parts = [INTRO, "\n".join(crates) + "\n"]
    parts += [f"{'=' * 80}\n{', '.join(dict.fromkeys(users))}\n\n{text}\n" for text, users in texts.items()]
    return "\n".join(parts)


def main() -> int:
    text = notices()
    if "--check" not in sys.argv[1:]:
        OUTPUT.write_text(text, encoding="utf8", newline="\n")
    elif not OUTPUT.exists() or OUTPUT.read_text(encoding="utf8") != text:
        print("THIRD-PARTY-LICENSES.txt is out of date: run python tools/notices.py", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
