"""Fail closed unless the exact run's expected real Safari proof exists."""
import argparse
import json
from pathlib import Path

from tools.ios_safari_probe_runner import validated_safari_evidence


def require_evidence(kind: str, root: Path) -> Path:
    filenames = {
        "desktop": "safari-macos-15-intel.json",
        "ios": "ios-safari-macos-15-intel.json",
    }
    path = root / filenames[kind]
    files = sorted(root.rglob("*.json")) if root.is_dir() else []
    try:
        # Only one exact evidence file; reject aliases and contradictory extras.
        valid = files == [path]
        if valid and kind == "ios":
            valid = validated_safari_evidence(path)
        elif valid:
            data = json.loads(path.read_text(encoding="utf-8"))
            valid = (
                isinstance(data, dict)
                and data.get("schema") == "ucr.browser-compatibility.v1"
                and data.get("browser_requested") == "safari"
                and data.get("evidence_kind") == "real-desktop-browser-webdriver-smoke"
                and data.get("passed") is True
                and data.get("failures") == []
            )
    except (OSError, ValueError, TypeError, AttributeError):
        valid = False
    if not valid:
        reason = (
            "no successful REAL Desktop Safari WebDriver evidence"
            if kind == "desktop"
            else "no successful real iOS Safari simulator evidence"
        )
        raise RuntimeError(reason)
    return path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("kind", choices=("desktop", "ios"))
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    print("Validated real Safari evidence:", require_evidence(args.kind, args.root))


if __name__ == "__main__":
    main()
