"""Dashboard API integration checks using an isolated temporary SQLite DB."""

import tempfile
import unittest
from pathlib import Path

import database


_TEST_DATABASE_DIRECTORY = tempfile.TemporaryDirectory(prefix="trustlens-dashboard-tests-")
database.DATABASE_PATH = Path(_TEST_DATABASE_DIRECTORY.name) / "dashboard-tests.sqlite"

# Importing the Flask app initializes its database. Point it at the temporary
# test database first so the real TRUSTLENS database is never changed here.
import app as app_module  # noqa: E402


class DashboardApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app_module.app.config.update(TESTING=True)
        cls.client = app_module.app.test_client()

    def setUp(self):
        connection = database.get_connection()
        try:
            connection.execute("DELETE FROM scans")
            connection.commit()
        finally:
            connection.close()

    def add_scan(self, message, channel="SMS", risk="Low", status="Safe", threat_type=None, sender="sender@example.invalid"):
        return database.add_scan(message, channel, risk, status, threat_type, sender)

    def test_dashboard_statistics_and_risk_percentages_use_database_rows(self):
        self.add_scan("ordinary notification")
        self.add_scan("credential message", risk="High", status="Threat", threat_type="Credential Requests")
        self.add_scan("critical link", risk="Critical", status="Threat", threat_type="Phishing Links")
        self.add_scan("caution message", risk="Medium", status="Threat", threat_type="Suspicious Urgency")

        stats = self.client.get("/api/dashboard/stats").get_json()
        distribution = self.client.get("/api/dashboard/risk").get_json()

        self.assertEqual(stats, {
            "total_scans": 4,
            "threats_detected": 3,
            "safe_messages": 1,
            "high_risk_alerts": 2,
        })
        self.assertEqual(distribution, {"Critical": 25.0, "High": 25.0, "Medium": 25.0, "Low": 25.0})

    def test_threat_categories_are_counts_of_threat_records(self):
        self.add_scan("combined categories", risk="High", status="Threat", threat_type="Credential Requests, Suspicious Urgency")
        self.add_scan("another credential scan", risk="High", status="Threat", threat_type="Credential Requests")
        self.add_scan("safe scan", threat_type="No known threat detected")

        payload = self.client.get("/api/dashboard/threats").get_json()
        counts = {row["threat_type"]: row["count"] for row in payload}
        self.assertEqual(counts, {
            "Credential Requests": 1,
            "Credential Requests, Suspicious Urgency": 1,
        })

    def test_recent_and_latest_threat_endpoints_return_real_records(self):
        self.add_scan("safe one")
        self.add_scan("suspicious one", risk="High", status="Threat", threat_type="Credential Requests")
        self.add_scan("safe two")

        recent = self.client.get("/api/scans").get_json()
        threats = self.client.get("/api/threats").get_json()

        self.assertEqual(len(recent), 3)
        self.assertEqual({row["message"] for row in recent}, {"safe one", "suspicious one", "safe two"})
        self.assertEqual([row["message"] for row in threats], ["suspicious one"])
        self.assertEqual(threats[0]["threat_type"], "Credential Requests")

    def test_search_returns_matches_and_empty_search_returns_no_rows(self):
        self.add_scan("urgent account verification", risk="High", status="Threat", threat_type="Credential Requests")
        self.add_scan("meeting reminder")

        match = self.client.get("/api/search?q=verification").get_json()
        empty = self.client.get("/api/search?q=").get_json()
        missing = self.client.get("/api/search?q=not-present").get_json()

        self.assertEqual(match["count"], 1)
        self.assertEqual(match["results"][0]["message"], "urgent account verification")
        self.assertEqual(empty, {"results": [], "count": 0})
        self.assertEqual(missing, {"results": [], "count": 0})

    def test_new_scan_is_saved_once_and_updates_dashboard_stats(self):
        safe_response = self.client.post("/api/scans", json={
            "message": "Meeting at noon.",
            "channel": "SMS",
            "sender": "colleague@example.invalid",
        })
        threat_response = self.client.post("/api/scans", json={
            "message": "Urgent: enter your OTP immediately.",
            "channel": "SMS",
        })
        self.assertEqual(safe_response.status_code, 201)
        self.assertEqual(threat_response.status_code, 201)
        saved_ids = {safe_response.get_json()["scan_id"], threat_response.get_json()["scan_id"]}

        stats = self.client.get("/api/dashboard/stats").get_json()
        distribution = self.client.get("/api/dashboard/risk").get_json()
        categories = self.client.get("/api/dashboard/threats").get_json()
        saved_rows = self.client.get("/api/scans").get_json()

        self.assertEqual(stats["total_scans"], 2)
        self.assertEqual(stats["threats_detected"], 1)
        self.assertEqual(stats["safe_messages"], 1)
        self.assertEqual(stats["high_risk_alerts"], 1)
        self.assertEqual(distribution["Low"], 50.0)
        self.assertEqual(distribution["High"], 50.0)
        self.assertEqual(len(saved_rows), 2)
        self.assertEqual({row["id"] for row in saved_rows}, saved_ids)
        self.assertEqual(len(categories), 1)
        self.assertIn("Credential Requests", categories[0]["threat_type"])

    def test_empty_database_returns_zero_counts_and_empty_lists(self):
        self.assertEqual(self.client.get("/api/dashboard/stats").get_json(), {
            "total_scans": 0,
            "threats_detected": 0,
            "safe_messages": 0,
            "high_risk_alerts": 0,
        })
        self.assertEqual(self.client.get("/api/scans").get_json(), [])
        self.assertEqual(self.client.get("/api/threats").get_json(), [])

    def test_dashboard_period_filters_use_real_scan_timestamps(self):
        today_id = self.add_scan("today safe")
        old_id = self.add_scan("old threat", risk="Critical", status="Threat", threat_type="Phishing Links")
        connection = database.get_connection()
        try:
            connection.execute("UPDATE scans SET created_at = datetime('now', '-40 days') WHERE id = ?", (old_id,))
            connection.commit()
        finally:
            connection.close()

        stats = self.client.get("/api/dashboard/stats?period=7d").get_json()
        risk = self.client.get("/api/dashboard/risk?period=7d").get_json()
        threats = self.client.get("/api/dashboard/threats?period=7d").get_json()
        self.assertEqual(stats, {"total_scans": 1, "threats_detected": 0, "safe_messages": 1, "high_risk_alerts": 0})
        self.assertEqual(risk, {"Critical": 0, "High": 0, "Medium": 0, "Low": 100.0})
        self.assertEqual(threats, [])
        self.assertTrue(today_id)
        self.assertEqual(self.client.get("/api/dashboard/stats?period=invalid").status_code, 400)

    def test_all_scan_and_threat_endpoints_can_return_complete_records(self):
        for index in range(12):
            status = "Threat" if index % 2 == 0 else "Safe"
            self.add_scan(f"saved message {index}", risk="High" if status == "Threat" else "Low", status=status, threat_type="Credential Requests" if status == "Threat" else None)
        self.assertEqual(len(self.client.get("/api/scans").get_json()), 10)
        self.assertEqual(len(self.client.get("/api/scans?limit=all").get_json()), 12)
        self.assertEqual(len(self.client.get("/api/threats").get_json()), 6)
        self.assertEqual(len(self.client.get("/api/threats?limit=all").get_json()), 6)

    def test_dashboard_contains_requested_categories_examples_and_real_filter_controls(self):
        html_response = self.client.get("/index.html")
        script_response = self.client.get("/script.js")
        try:
            html = html_response.get_data(as_text=True)
            script = script_response.get_data(as_text=True)
        finally:
            html_response.close()
            script_response.close()
        for category in (
            "Phishing", "Impersonation", "Financial Fraud", "Credential Theft",
            "Malicious Domains", "Social Engineering", "Fake Job and Recruitment Scams",
            "Suspicious URLs", "Credential Requests", "Suspicious Urgency", "Prize and Lottery Scams", "Identity Theft",
        ):
            self.assertTrue(category in html or category in script, category)
        self.assertIn("Illustrative examples only", html)
        self.assertIn("free-reward-examplme.invalid", html)
        self.assertEqual(html.count('class="period-select dashboard-period"'), 2)
        self.assertIn('href="history.html"', html)
        self.assertIn('href="threat.html"', html)
        section_order = [html.index(marker) for marker in (
            'class="welcome"', 'class="stats-grid"', 'class="charts-grid"',
            'class="bottom-grid"', 'class="panel education-panel"', 'class="panel examples-panel"',
        )]
        self.assertEqual(section_order, sorted(section_order))

    def test_full_scan_and_threat_pages_use_live_records_and_responsive_scroll_styles(self):
        history_response = self.client.get("/history.html")
        threat_response = self.client.get("/threat.html")
        styles_response = self.client.get("/styles.css")
        try:
            history = history_response.get_data(as_text=True)
            threat = threat_response.get_data(as_text=True)
            styles = styles_response.get_data(as_text=True)
        finally:
            history_response.close()
            threat_response.close()
            styles_response.close()
        self.assertIn("/api/scans?limit=all", history)
        self.assertIn("/api/threats?limit=all", threat)
        self.assertNotIn("Sample project data", threat)
        self.assertIn("scrollbar-color", styles)
        self.assertIn("::-webkit-scrollbar-thumb", styles)
        self.assertIn("@media (max-width: 420px)", styles)
        self.assertNotIn("FULL WINDOW FIT", styles)
        self.assertIn(".latest-panel {\n  display: flex;", styles)
        self.assertIn(".threat-list {\n  flex: 1 1 auto;", styles)

    def test_existing_pages_and_dashboard_assets_still_load(self):
        for path in (
            "/", "/index.html", "/scanner.html", "/history.html",
            "/threat.html", "/feedback.html", "/settings.html",
            "/styles.css", "/scanner.css", "/script.js", "/scanner.js",
        ):
            with self.subTest(path=path):
                response = self.client.get(path)
                try:
                    self.assertEqual(response.status_code, 200)
                    self.assertGreater(len(response.get_data()), 0)
                finally:
                    response.close()


if __name__ == "__main__":
    unittest.main()
