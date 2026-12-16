"""Monitoring: comparison, alert rules, due monitors run through the stores."""

from __future__ import annotations

import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from lab_server import start
from surfacelens import monitor
from surfacelens.monitor import Monitor, MonitorStore, diff_recon, diff_scans, is_alert, is_change, run_due, summary
from surfacelens.projects import ProjectStore
from surfacelens.ui import App, Store


def scan(grade, *ids, sev="high"):
    return {
        "target": "https://a.io/",
        "started_at": "2026-01-01",
        "grade": grade,
        "score": 0,
        "findings": [{"id": i, "title": i, "severity": sev} for i in ids],
    }


class DiffTests(unittest.TestCase):
    def test_scan_diff(self):
        d = diff_scans(scan("B", "x", "y"), scan("C", "y", "z"))
        self.assertEqual(([f["id"] for f in d["new"]], [f["id"] for f in d["fixed"]]), (["z"], ["x"]))
        self.assertTrue(is_change(d) and is_alert(d))
        self.assertIn("B → C", summary(d))
        same = diff_scans(scan("A", "x", sev="low"), scan("A", "x", sev="low"))
        self.assertFalse(is_change(same) or is_alert(same))
        better = diff_scans(scan("C", "x", sev="low"), scan("B"))
        self.assertTrue(is_change(better))
        self.assertFalse(is_alert(better))

    def test_recon_diff_flags_new_port(self):
        old = {"domain": "a.io", "hosts": [{"name": "a.io"}], "ports": [], "findings": []}
        new = {
            "domain": "a.io",
            "hosts": [{"name": "a.io"}, {"name": "dev.a.io"}],
            "ports": [{"host": "dev.a.io", "port": 3306}],
            "findings": [],
        }
        d = diff_recon(old, new)
        self.assertEqual(d["hosts"]["new"], ["dev.a.io"])
        self.assertTrue(is_alert(d))


class PrivateTargetTests(unittest.TestCase):
    def test_unattended_run_refuses_private_target_outside_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            app = App(allow_private=True, store=Store(base / "history.json"), projects=ProjectStore(base / "p.json"))
            app.monitors = MonitorStore(base)
            app.monitors.items.append(Monitor(target="http://127.0.0.1:9"))
            run_due(app, app.monitors)
            self.assertIn("not a public address", app.monitors.items[0].last_change.get("error", ""))
            self.assertEqual(app.store.items, [])


class StoreTests(unittest.TestCase):
    def test_due_and_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            st = MonitorStore(Path(tmp))
            m = st.upsert({"target": "a.io", "every_hours": 6})
            now = datetime.now(timezone.utc)
            self.assertTrue(m.due(now))
            m.last_run = (now - timedelta(hours=5)).isoformat()
            self.assertFalse(m.due(now))
            self.assertEqual(len(MonitorStore(Path(tmp)).items), 1)  # persisted
            with self.assertRaises(ValueError):
                st.upsert({"target": "a.io", "every_hours": 2})


class RunTests(unittest.TestCase):
    def test_second_run_records_change_and_alerts(self):
        server = start()
        port = server.server_address[1]
        try:
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                app = App(
                    allow_private=True, store=Store(base / "history.json"), projects=ProjectStore(base / "p.json")
                )
                app.projects.upsert({"name": "Lab", "scope": ["127.0.0.1"], "authorized": True})
                app.monitors = MonitorStore(base)
                app.monitors.items.append(Monitor(target=f"http://127.0.0.1:{port}"))
                with mock.patch.object(monitor, "send_alert") as alert:
                    self.assertEqual(run_due(app, app.monitors), 1)
                    self.assertEqual(run_due(app, app.monitors), 0)  # not due again yet
                    # pretend the first result was cleaner, then rerun
                    app.store.items[0]["findings"] = []
                    app.store.items[0]["grade"] = "A"
                    app.monitors.items[0].last_run = ""
                    run_due(app, app.monitors)
                    self.assertTrue(alert.called)
                ev = app.monitors.events[0]
                self.assertTrue(ev["alert"])
                self.assertTrue(ev["diff"]["new"])
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
