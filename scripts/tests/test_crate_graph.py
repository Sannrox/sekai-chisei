"""The workspace dependency gate, on small made-up graphs."""

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("crate_graph", ROOT / "scripts/check-crate-graph.py")
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)

RULES = {
    "layers": [["sekai-types", "chisei-provider"], ["sekai-core", "sekai-admin"], ["sekai-app"]],
    "both_planes": ["sekai-admin", "sekai-app"],
    "heavy": ["tokio"],
    "core": {"sekai-types": ["serde"]},
}
MEMBERS = [crate for layer in RULES["layers"] for crate in layer]


def metadata(*edges, members=MEMBERS):
    """`cargo metadata` output for (crate, dependency[, kind]) edges."""
    names = {name for edge in edges for name in edge[:2]} | set(members)
    return {
        "packages": [{"id": f"id:{name}", "name": name} for name in names],
        "workspace_members": [f"id:{name}" for name in members],
        "resolve": {
            "nodes": [
                {
                    "id": f"id:{name}",
                    "deps": [
                        {"pkg": f"id:{edge[1]}", "dep_kinds": [{"kind": (*edge, None)[2]}]}
                        for edge in edges
                        if edge[0] == name
                    ],
                }
                for name in names
            ]
        },
    }


class CrateGraphTest(unittest.TestCase):
    def found(self, *edges, **kwargs):
        return gate.violations(metadata(*edges, **kwargs), RULES)

    def assert_one(self, found, *parts):
        self.assertEqual(len(found), 1, found)
        for part in parts:
            self.assertIn(part, found[0])

    def test_allowed_edges_pass(self):
        self.assertEqual(
            self.found(
                ("sekai-types", "serde"),
                ("sekai-core", "sekai-types"),
                ("sekai-core", "tokio"),
                ("sekai-admin", "chisei-provider"),
                ("sekai-app", "sekai-core"),
            ),
            [],
        )

    def test_a_dependency_on_the_same_or_a_higher_layer_fails(self):
        self.assert_one(self.found(("chisei-provider", "sekai-core")), "chisei-provider -> sekai-core")
        self.assert_one(self.found(("sekai-admin", "sekai-core")), "not in a lower layer")
        self.assert_one(self.found(("chisei-provider", "sekai-core", "build")), "sekai-core")

    def test_sekai_reaches_chisei_neither_directly_nor_through_a_shared_crate(self):
        self.assert_one(self.found(("sekai-core", "chisei-provider")), "sekai-core -> chisei-provider", "0096")
        self.assert_one(self.found(("sekai-core", "sekai-admin")), "sekai-core -> sekai-admin", "0096")

    def test_a_core_crate_keeps_to_its_allowlist(self):
        self.assert_one(self.found(("sekai-types", "rand")), "sekai-types -> rand", "allowlist")

    def test_a_core_crate_cannot_reach_a_heavy_crate_through_an_allowed_one(self):
        found = self.found(("sekai-types", "serde"), ("serde", "tokio"))
        self.assert_one(found, "sekai-types reaches tokio")

    def test_development_dependencies_are_free(self):
        self.assertEqual(self.found(("sekai-types", "tokio", "dev"), ("sekai-types", "sekai-app", "dev")), [])

    def test_a_crate_without_a_layer_fails(self):
        self.assert_one(self.found(members=[*MEMBERS, "sekai-new"]), "sekai-new")
        self.assert_one(self.found(members=MEMBERS[1:]), MEMBERS[0])


if __name__ == "__main__":
    unittest.main()
