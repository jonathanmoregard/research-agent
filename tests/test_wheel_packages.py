"""The installed MCP server must be able to import every repo package it uses.

pytest runs with the repo root on sys.path, so a package missing from the
wheel passes every other test and fails only once nix installs the wheel.
"""

import ast
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _wheel_packages() -> set[str]:
    data = tomllib.loads((ROOT / "pyproject.toml").read_text())
    return set(data["tool"]["hatch"]["build"]["targets"]["wheel"]["packages"])


def _local_imports(package: str) -> set[str]:
    found: set[str] = set()
    for path in (ROOT / package).rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(), str(path))):
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            else:
                continue
            for name in names:
                top = name.split(".")[0]
                if (ROOT / top).is_dir() and top != package:
                    found.add(top)
    return found


def test_wheel_ships_every_repo_package_the_server_imports():
    missing = _local_imports("mcp_server") - _wheel_packages()
    assert not missing, f"pyproject wheel packages lack {sorted(missing)}"
