
import sqlite3
from pathlib import Path

# Store database inside the backend folder
DATABASE_PATH = Path(__file__).parent / "trustlens.db"


def get_connection():
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def _create_feedback_table(connection):
    connection.execute("""
        CREATE TABLE IF NOT EXISTS feedback (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER,
            email TEXT CHECK (email IS NULL OR length(email) <= 254),
            feedback_type TEXT NOT NULL CHECK (feedback_type IN (
                'False Positive', 'False Negative', 'Incorrect Risk Level', 'Other', 'Missed Threat'
            )),
            explanation TEXT NOT NULL CHECK (length(explanation) BETWEEN 1 AND 2000),
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            review_status TEXT NOT NULL DEFAULT 'Pending'
                CHECK (review_status IN ('Pending', 'Reviewed', 'Resolved')),
            FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE RESTRICT
        )
    """)


def _migrate_feedback_table(connection, existing_columns):
    scan_id_column = "scan_id" if "scan_id" in existing_columns else "NULL"
    email_column = "email" if "email" in existing_columns else "NULL"
    connection.execute("DROP INDEX IF EXISTS ux_feedback_scan_type_explanation")
    connection.execute("DROP INDEX IF EXISTS ux_feedback_submission_dedup")
    connection.execute("ALTER TABLE feedback RENAME TO feedback_legacy")
    _create_feedback_table(connection)
    connection.execute(f"""
        INSERT INTO feedback (id, scan_id, email, feedback_type, explanation, created_at, review_status)
        SELECT id, {scan_id_column}, {email_column}, feedback_type, explanation, created_at, review_status
        FROM feedback_legacy
    """)
    connection.execute("DROP TABLE feedback_legacy")


def initialize_database():
    connection = get_connection()
    try:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS scans (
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
        _create_feedback_table(connection)
        feedback_columns = {
            row["name"]: row for row in connection.execute("PRAGMA table_info(feedback)").fetchall()
        }
        feedback_schema = connection.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'feedback'"
        ).fetchone()["sql"] or ""
        needs_migration = (
            "email" not in feedback_columns
            or feedback_columns.get("scan_id", {"notnull": 1})["notnull"]
            or "'False Negative'" not in feedback_schema
            or "'Incorrect Risk Level'" not in feedback_schema
        )
        if needs_migration:
            _migrate_feedback_table(connection, feedback_columns)

        connection.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS ux_feedback_submission_dedup
            ON feedback (COALESCE(scan_id, 0), COALESCE(lower(email), ''), feedback_type, explanation)
        """)
        connection.commit()
    finally:
        connection.close()


def add_scan(message, channel, risk, status,
              threat_type=None, sender=None):

    connection = get_connection()
    try:
        cursor = connection.execute("""
            INSERT INTO scans
            (message, channel, risk, threat_type, status, sender)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (message, channel, risk, threat_type, status, sender))
        scan_id = cursor.lastrowid
        connection.commit()
        return scan_id
    finally:
        connection.close()


def get_all_scans():
    connection = get_connection()
    try:
        scans = connection.execute("""
            SELECT * FROM scans
            ORDER BY created_at DESC
        """).fetchall()
        return [dict(scan) for scan in scans]
    finally:
        connection.close()


def get_scan_statistics(period="all"):
    period_sql = {
        "today": "created_at >= datetime('now', 'start of day')",
        "7d": "created_at >= datetime('now', '-7 days')",
        "30d": "created_at >= datetime('now', '-30 days')",
        "all": "1 = 1",
    }[period]
    connection = get_connection()
    try:
        total = connection.execute(f"SELECT COUNT(*) FROM scans WHERE {period_sql}").fetchone()[0]

        threats = connection.execute(f"""
            SELECT COUNT(*) FROM scans
            WHERE status = 'Threat' AND {period_sql}
        """).fetchone()[0]

        safe = connection.execute(f"""
            SELECT COUNT(*) FROM scans
            WHERE status = 'Safe' AND {period_sql}
        """).fetchone()[0]

        high_risk = connection.execute(f"""
            SELECT COUNT(*) FROM scans
            WHERE risk IN ('Critical', 'High') AND {period_sql}
        """).fetchone()[0]

        return {
            "total_scans": total,
            "threats_detected": threats,
            "safe_messages": safe,
            "high_risk_alerts": high_risk
        }
    finally:
        connection.close()


class UnknownScanError(ValueError):
    """Raised when feedback references a scan that is not in the database."""


class DuplicateFeedbackError(ValueError):
    """Raised when an identical challenge was already submitted for a scan."""


def add_feedback(scan_id, feedback_type, explanation, email=None):
    connection = get_connection()
    try:
        if scan_id is not None:
            scan = connection.execute("SELECT id FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if scan is None:
                raise UnknownScanError("Scan ID does not exist")
        try:
            cursor = connection.execute("""
                INSERT INTO feedback (scan_id, email, feedback_type, explanation)
                VALUES (?, ?, ?, ?)
            """, (scan_id, email, feedback_type, explanation))
        except sqlite3.IntegrityError as error:
            if "UNIQUE constraint failed" in str(error):
                raise DuplicateFeedbackError("An identical feedback submission already exists") from error
            raise
        connection.commit()
        row = connection.execute("""
            SELECT id, scan_id, email, feedback_type, created_at, review_status
            FROM feedback WHERE id = ?
        """, (cursor.lastrowid,)).fetchone()
        return dict(row)
    finally:
        connection.close()


def get_feedback_queue():
    connection = get_connection()
    try:
        rows = connection.execute("""
            SELECT id, scan_id, email, feedback_type, explanation, created_at, review_status
            FROM feedback
            ORDER BY CASE review_status WHEN 'Pending' THEN 0 WHEN 'Reviewed' THEN 1 ELSE 2 END,
                     created_at ASC, id ASC
        """).fetchall()
        return [dict(row) for row in rows]
    finally:
        connection.close()


def update_feedback_status(feedback_id, review_status):
    connection = get_connection()
    try:
        row = connection.execute(
            "SELECT id, review_status FROM feedback WHERE id = ?", (feedback_id,)
        ).fetchone()
        if row is None:
            return None
        if row["review_status"] == "Resolved":
            return None
        connection.execute(
            "UPDATE feedback SET review_status = ? WHERE id = ?",
            (review_status, feedback_id),
        )
        connection.commit()
        updated = connection.execute("""
            SELECT id, scan_id, email, feedback_type, explanation, created_at, review_status
            FROM feedback WHERE id = ?
        """, (feedback_id,)).fetchone()
        return dict(updated)
    finally:
        connection.close()


if __name__ == "__main__":
    initialize_database()
    print("TRUSTLENS database initialized successfully!")
