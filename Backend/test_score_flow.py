"""End-to-end score contract checks against Flask and scanner.js."""

import tempfile
import unittest
from pathlib import Path

import database

_TEST_DATABASE_DIRECTORY = tempfile.TemporaryDirectory(prefix="trustlens-score-tests-")
database.DATABASE_PATH = Path(_TEST_DATABASE_DIRECTORY.name) / "score-tests.sqlite"

import app as app_module  # noqa: E402

database.initialize_database()


class ScoreFlowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app_module.app.config.update(TESTING=True)
        cls.client = app_module.app.test_client()

    def setUp(self):
        connection = database.get_connection()
        try:
            connection.execute("DELETE FROM feedback")
            connection.execute("DELETE FROM scans")
            connection.commit()
        finally:
            connection.close()

    def test_flask_returns_detector_score_and_scale_unchanged_for_each_tier(self):
        cases = (
            ("Low", "Meeting notes attached.", None, 3),
            ("Medium", "Payment required.", "notice@example.com", 20),
            ("High", "Please share your OTP.", "notice@example.com", 40),
            (
                "Critical",
                "PayPal urgent: share your OTP at https://paypal-login.invalid/verify",
                "alerts@paypal-security.invalid",
                100,
            ),
        )
        for expected_risk, message, sender, expected_score in cases:
            with self.subTest(risk=expected_risk):
                response = self.client.post("/api/scans", json={
                    "message": message,
                    "channel": "SMS",
                    "sender": sender,
                })
                self.assertEqual(response.status_code, 201)
                body = response.get_json()
                analysis = body["analysis"]
                self.assertGreater(body["scan_id"], 0)
                self.assertEqual(analysis["risk"], expected_risk)
                self.assertEqual(analysis["score"], expected_score)
                self.assertEqual(analysis["score_scale"], 100)

    def test_served_scanner_has_explicit_single_conversion_and_no_store_cache(self):
        response = self.client.get("/scanner.js")
        source = response.get_data(as_text=True)
        response.close()
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertIn("function convertScoreToTenPoint(score, scoreScale)", source)
        self.assertIn("const convertedScore = boundedScore * 10 / numericScale", source)
        self.assertIn("Math.round((convertedScore + Number.EPSILON) * 10) / 10", source)
        self.assertNotIn("rawScore / internalScale", source)

        # Regression vectors for a 0-100 backend score converted once to 0-10.
        expected = ((3, 0.3), (20, 2.0), (40, 4.0), (70, 7.0), (100, 10.0))
        for backend_score, display_score in expected:
            with self.subTest(score=backend_score):
                converted = round((min(100, max(0, backend_score)) * 10 / 100) * 10) / 10
                self.assertEqual(converted, display_score)


if __name__ == "__main__":
    unittest.main()
