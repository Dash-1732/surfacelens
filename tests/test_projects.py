"""Projects store and the authorised-scope rules."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from surfacelens.projects import ProjectStore, host_in_scope, normalise_pattern


class ScopeRuleTests(unittest.TestCase):
    def test_exact_and_wildcard(self):
        scope = ["example.com", "*.shop.example.com"]
        self.assertTrue(host_in_scope("example.com", scope))
        self.assertTrue(host_in_scope("api.shop.example.com", scope))
        self.assertFalse(host_in_scope("shop.example.com", scope))  # wildcard excludes the apex
        self.assertFalse(host_in_scope("www.example.com", scope))
        self.assertFalse(host_in_scope("example.com.evil.io", scope))
        self.assertFalse(host_in_scope("evilexample.com", ["*.example.com"]))

    def test_normalisation(self):
        self.assertEqual(normalise_pattern(" https://Example.COM/path "), "example.com")
        self.assertEqual(normalise_pattern("*.Example.com"), "*.example.com")
        for bad in ("", "*", "exa mple.com", "*.*.com", "-bad.com"):
            with self.assertRaises(ValueError, msg=bad):
                normalise_pattern(bad)


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "projects.json"

    def tearDown(self):
        self.tmp.cleanup()

    def test_scope_only_counts_when_authorised(self):
        store = ProjectStore(self.path)
        store.upsert({"name": "Client A", "scope": ["a.io"], "authorized": False})
        self.assertIsNone(store.authorising_project("a.io"))
        p = store.upsert(
            {"name": "Client B", "scope": ["*.b.io"], "authorized": True, "authorization": "Contrat 12/2026"}
        )
        self.assertEqual(store.authorising_project("x.b.io").id, p.id)

    def test_persistence_update_and_delete(self):
        store = ProjectStore(self.path)
        p = store.upsert({"name": "C", "sites": ["c.io", " "], "scope": ["c.io"], "authorized": True})
        self.assertEqual(p.sites, ["c.io"])
        store.upsert({"id": p.id, "name": "C2", "scope": ["c.io"], "authorized": True})
        reloaded = ProjectStore(self.path)
        self.assertEqual([x.name for x in reloaded.list()], ["C2"])
        reloaded.delete(p.id)
        self.assertEqual(ProjectStore(self.path).list(), [])

    def test_authorised_requires_scope_and_name(self):
        store = ProjectStore(self.path)
        self.assertFalse(store.upsert({"name": "D", "authorized": True}).authorized)
        with self.assertRaises(ValueError):
            store.upsert({"name": "  "})


if __name__ == "__main__":
    unittest.main()
