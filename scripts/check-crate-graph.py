#!/usr/bin/env python3
"""Fail when a workspace crate gains a dependency its layer does not allow.

    python3 scripts/check-crate-graph.py

Compares the graph cargo resolves with scripts/crate-layers.toml. Development
dependencies are ignored: they do not reach dependents and may point upward.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "scripts" / "crate-layers.toml"

# Crate name to the names it depends on, for one or more dependency kinds.
Graph = dict[str, set[str]]


def resolved_metadata() -> dict:
    # All features, so an optional dependency counts too.
    command = ["cargo", "metadata", "--locked", "--all-features", "--format-version", "1"]
    return json.loads(subprocess.run(command, cwd=ROOT, check=True, stdout=subprocess.PIPE).stdout)


def graph(metadata: dict, kinds: set[str | None]) -> Graph:
    """Edges of the given kinds; cargo reports a normal dependency as None."""
    names = {package["id"]: package["name"] for package in metadata["packages"]}
    edges: Graph = {}
    for node in metadata["resolve"]["nodes"]:
        # Two versions of one crate share a name, so their edges are merged.
        edges.setdefault(names[node["id"]], set()).update(
            names[dep["pkg"]]
            for dep in node["deps"]
            if any(kind["kind"] in kinds for kind in dep["dep_kinds"])
        )
    return edges


def reachable(edges: Graph, start: str) -> set[str]:
    seen: set[str] = set()
    pending = [start]
    while pending:
        for name in edges[pending.pop()] - seen:
            seen.add(name)
            pending.append(name)
    return seen


def violations(metadata: dict, rules: dict) -> list[str]:
    names = {package["id"]: package["name"] for package in metadata["packages"]}
    members = {names[member] for member in metadata["workspace_members"]}
    layer = {crate: level for level, crates in enumerate(rules["layers"]) for crate in crates}
    if members != layer.keys():
        # Without a layer for every crate the other checks mean nothing.
        return [
            f"{crate} is in the workspace or in crate-layers.toml, but not in both"
            for crate in sorted(members ^ layer.keys())
        ]

    def on_sekai_side(crate: str) -> bool:
        return not crate.startswith("chisei-") and crate not in rules["both_planes"]

    found = []
    built = graph(metadata, {None, "build"})
    for crate in sorted(members):
        for dependency in sorted(built[crate] & members):
            if on_sekai_side(crate) and not on_sekai_side(dependency):
                found.append(f"{crate} -> {dependency}: Sekai never depends on Chisei (ADR 0096)")
            elif layer[dependency] >= layer[crate]:
                found.append(f"{crate} -> {dependency}: {dependency} is not in a lower layer")

    normal = graph(metadata, {None})
    for crate, allowed in rules["core"].items():
        for dependency in sorted(normal[crate] - set(allowed)):
            found.append(f"{crate} -> {dependency}: not on the allowlist of {crate}")
        for dependency in sorted(reachable(normal, crate) & set(rules["heavy"])):
            found.append(f"{crate} reaches {dependency}, which no core crate may")
    return found


def main() -> int:
    with RULES.open("rb") as file:
        rules = tomllib.load(file)
    found = violations(resolved_metadata(), rules)
    for line in found:
        print(f"check-crate-graph: {line}", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
