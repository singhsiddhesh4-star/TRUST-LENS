"""Feedback API checks use an isolated temporary SQLite database."""

import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

import database

_TEST_DATABASE_DIRECTORY = tempfile.TemporaryDirectory(prefix="trustlens-feedback-tests-")
database.DATABASE_PATH = Path(_TEST_DATABASE_DIRECTORY.name) / "feedback-tests.sqlite"

import app as app_module  # noqa: E402

database.initialize_database()


class FeedbackApiTests(unittest.TestCase):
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
        self.scan_id = database.add_scan(
            "Synthetic test scan", "SMS", "Low", "Safe", "No known threat detected", "sender@example.invalid"
        )

    def submit(self, **overrides):
        payload = {
            "scan_id": self.scan_id,
            "feedback_type": "False Positive",
            "explanation": "This saved message is a legitimate notice.",
        }
        payload.update(overrides)
        return self.client.post("/api/feedback", json=payload)

    def test_feedback_persists_against_real_scan_without_echoing_explanation(self):
        response = self.submit()
        self.assertEqual(response.status_code, 201)
        body = response.get_json()
        self.assertEqual(body["scan_id"], self.scan_id)
        self.assertEqual(body["review_status"], "Pending")
        self.assertIn("feedback_id", body)
        self.assertNotIn("explanation", body)
        rows = database.get_feedback_queue()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["explanation"], "This saved message is a legitimate notice.")

    def test_feedback_can_be_submitted_without_scan_id_and_with_optional_email(self):
        response = self.client.post("/api/feedback", json={
            "feedback_type": "False Negative",
            "email": "  user@example.com  ",
            "explanation": "A message was incorrectly marked safe.",
        })
        self.assertEqual(response.status_code, 201)
        self.assertIsNone(response.get_json()["scan_id"])
        feedback = database.get_feedback_queue()[0]
        self.assertIsNone(feedback["scan_id"])
        self.assertEqual(feedback["email"], "user@example.com")
        self.assertEqual(feedback["feedback_type"], "False Negative")
        queued = self.client.get("/api/feedback/review").get_json()["feedback"][0]
        self.assertIsNone(queued["scan_id"])
        self.assertEqual(queued["email"], "user@example.com")

    def test_feedback_email_is_optional_but_validated_when_present(self):
        response = self.client.post("/api/feedback", json={
            "feedback_type": "Incorrect Risk Level",
            "explanation": "The displayed risk level was too high.",
        })
        self.assertEqual(response.status_code, 201)
        self.assertIsNone(database.get_feedback_queue()[0]["email"])
        self.assertEqual(self.submit(email="not-an-email").status_code, 400)

    def test_legacy_feedback_schema_migrates_without_losing_existing_rows(self):
        previous_path = database.DATABASE_PATH
        with tempfile.TemporaryDirectory(prefix="trustlens-legacy-feedback-") as directory:
            database.DATABASE_PATH = Path(directory) / "legacy.sqlite"
            connection = database.get_connection()
            try:
                connection.execute("""
                    CREATE TABLE scans (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        message TEXT NOT NULL,
                        channel TEXT NOT NULL,
                        sender TEXT,
                        risk TEXT NOT NULL,
                        threat_type TEXT,
                        status TEXT NOT NULL,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                """)
                connection.execute("""
                    CREATE TABLE feedback (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        scan_id INTEGER NOT NULL,
                        feedback_type TEXT NOT NULL CHECK (feedback_type IN ('False Positive', 'Missed Threat', 'Other')),
                        explanation TEXT NOT NULL CHECK (length(explanation) BETWEEN 1 AND 2000),
                        created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                        review_status TEXT NOT NULL DEFAULT 'Pending'
                            CHECK (review_status IN ('Pending', 'Reviewed', 'Resolved')),
                        FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE RESTRICT
                    )
                """)
                connection.execute("""
                    CREATE UNIQUE INDEX ux_feedback_scan_type_explanation
                    ON feedback (scan_id, feedback_type, explanation)
                """)
                connection.execute("""
                    INSERT INTO scans (id, message, channel, risk, status)
                    VALUES (17, 'Legacy scan', 'SMS', 'Low', 'Safe')
                """)
                connection.execute("""
                    INSERT INTO feedback (id, scan_id, feedback_type, explanation)
                    VALUES (23, 17, 'Missed Threat', 'Legacy feedback')
                """)
                connection.commit()
            finally:
                connection.close()

            try:
                database.initialize_database()
                legacy = database.get_feedback_queue()[0]
                self.assertEqual(legacy["id"], 23)
                self.assertEqual(legacy["scan_id"], 17)
                self.assertIsNone(legacy["email"])
                self.assertEqual(legacy["explanation"], "Legacy feedback")
                new_feedback = database.add_feedback(None, "False Positive", "No scan attached", "user@example.com")
                self.assertIsNone(new_feedback["scan_id"])
            finally:
                database.DATABASE_PATH = previous_path

    def test_scanner_api_scan_id_can_be_challenged_without_manual_database_id(self):
        scan_response = self.client.post("/api/scans", json={
            "message": "Your OTP is 482913. Do not share it.",
            "channel": "SMS",
            "sender": "bank.example",
        })
        self.assertEqual(scan_response.status_code, 201)
        scan_id = scan_response.get_json()["scan_id"]
        challenge = self.client.post("/api/feedback", json={
            "scan_id": scan_id,
            "feedback_type": "Other",
            "explanation": "Testing the scanner challenge link.",
        })
        self.assertEqual(challenge.status_code, 201)
        self.assertEqual(challenge.get_json()["scan_id"], scan_id)

    def test_unknown_or_malformed_scan_references_are_rejected(self):
        self.assertEqual(self.submit(scan_id=999999).status_code, 404)
        self.assertEqual(self.submit(scan_id=None).status_code, 201)
        for bad_id in (0, -1, "1", True):
            with self.subTest(scan_id=bad_id):
                self.assertEqual(self.submit(scan_id=bad_id).status_code, 400)

    def test_feedback_fields_and_explanation_length_are_validated(self):
        for feedback_type in ("False Positive", "False Negative", "Incorrect Risk Level", "Other", "Missed Threat"):
            with self.subTest(feedback_type=feedback_type):
                self.assertEqual(self.submit(feedback_type=feedback_type).status_code, 201)
        self.assertEqual(self.submit(feedback_type="Unsupported").status_code, 400)
        self.assertEqual(self.submit(explanation="  ").status_code, 400)
        self.assertEqual(self.submit(explanation="x" * 2001).status_code, 400)
        self.assertEqual(self.client.post("/api/feedback", data="[]", content_type="application/json").status_code, 400)

    def test_identical_duplicate_challenge_is_rejected(self):
        self.assertEqual(self.submit().status_code, 201)
        self.assertEqual(self.submit(explanation="  This saved message is a legitimate notice.  ").status_code, 409)

    def test_review_queue_is_private_and_status_transitions_work(self):
        feedback = self.submit().get_json()
        denied = self.client.get("/api/feedback/review", environ_overrides={"REMOTE_ADDR": "203.0.113.8"})
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(self.client.get("/api/feedback").status_code, 404)

        queue = self.client.get("/api/feedback/review")
        self.assertEqual(queue.status_code, 200)
        self.assertEqual(queue.get_json()["feedback"][0]["id"], feedback["feedback_id"])
        self.assertEqual(queue.headers["Cache-Control"], "no-store")

        invalid = self.client.patch(f"/api/feedback/{feedback['feedback_id']}/review", json={"review_status": "Pending"})
        self.assertEqual(invalid.status_code, 400)
        malformed = self.client.patch(f"/api/feedback/{feedback['feedback_id']}/review", json={"review_status": []})
        self.assertEqual(malformed.status_code, 400)
        reviewed = self.client.patch(f"/api/feedback/{feedback['feedback_id']}/review", json={"review_status": "Reviewed"})
        self.assertEqual(reviewed.get_json()["feedback"]["review_status"], "Reviewed")
        resolved = self.client.patch(f"/api/feedback/{feedback['feedback_id']}/review", json={"review_status": "Resolved"})
        self.assertEqual(resolved.get_json()["feedback"]["review_status"], "Resolved")
        self.assertEqual(self.client.patch(f"/api/feedback/{feedback['feedback_id']}/review", json={"review_status": "Reviewed"}).status_code, 404)

    def test_remote_review_can_use_only_a_configured_long_bearer_token(self):
        token = "t" * 40
        remote = {"REMOTE_ADDR": "203.0.113.9"}
        self.assertEqual(self.client.get("/api/feedback/review", environ_overrides=remote, headers={"Authorization": "Bearer short"}).status_code, 403)
        with patch.dict("os.environ", {"TRUSTLENS_REVIEW_TOKEN": token}):
            denied = self.client.get("/api/feedback/review", environ_overrides=remote)
            allowed = self.client.get("/api/feedback/review", environ_overrides=remote, headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(allowed.status_code, 200)

    def test_database_initialization_is_additive_and_preserves_scan_feedback(self):
        submitted = self.submit().get_json()
        database.initialize_database()
        records = database.get_feedback_queue()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["id"], submitted["feedback_id"])
        self.assertEqual(records[0]["scan_id"], self.scan_id)

    def test_pages_and_private_backend_assets_are_routed_safely(self):
        for path in ("/feedback.html", "/feedback.js", "/scanner.html", "/scanner.js", "/scanner.css", "/styles.css", "/script.js"):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200)
                response.close()
        for path in ("/review.html", "/review.js"):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 404)
                response.close()
        for path in ("/Backend/app.py", "/Backend/database.py", "/Backend/trustlens.db"):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 404)
                response.close()

    def test_feedback_review_page_and_navigation_are_removed(self):
        for page in ("index.html", "scanner.html", "history.html", "threat.html", "feedback.html", "settings.html"):
            with self.subTest(page=page):
                response = self.client.get(f"/{page}")
                body = response.get_data(as_text=True)
                self.assertEqual(response.status_code, 200)
                self.assertNotIn('href="review.html"', body)
                self.assertNotIn("Feedback Review", body)
                self.assertIn('href="feedback.html"', body)
                if page == "feedback.html":
                    self.assertIn('<form id="feedback-form">', body)
                    self.assertIn('<script src="feedback.js"></script>', body)
                    self.assertIn('id="feedback-type"', body)
                    self.assertIn('id="feedback-email"', body)
                    self.assertIn('id="feedback-details"', body)
                    self.assertNotIn("scan_id", body)
                response.close()

        script_response = self.client.get("/feedback.js")
        script = script_response.get_data(as_text=True)
        script_response.close()
        self.assertNotIn("scan_id", script)


if __name__ == "__main__":
    unittest.main()
