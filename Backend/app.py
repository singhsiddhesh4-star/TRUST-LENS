
import os
import hmac
import re
from pathlib import Path

from flask import Flask, abort, jsonify, request, send_from_directory
from detector import analyze_message
from flask_cors import CORS

from database import (
    initialize_database,
    get_connection,
    get_all_scans,
    get_scan_statistics,
    add_scan,
    add_feedback, get_feedback_queue, update_feedback_status,
    UnknownScanError, DuplicateFeedbackError
)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024

# The frontend is normally served by this Flask app, so same-origin requests
# need no CORS headers. Set TRUSTLENS_FRONTEND_ORIGIN only for a separate UI.
frontend_origin = os.environ.get("TRUSTLENS_FRONTEND_ORIGIN")
if frontend_origin:
    CORS(app, resources={r"/api/*": {"origins": [frontend_origin]}})

# Initialize database
initialize_database()


# SERVE ONLY THE FRONTEND FILES
FRONTEND_DIR = Path(app.root_path).parent
FRONTEND_FILES = {
    "index.html", "scanner.html", "history.html", "threat.html",
    "feedback.html", "settings.html", "styles.css", "scanner.css",
    "script.js", "scanner.js", "feedback.js",
}


@app.errorhandler(413)
def request_too_large(_error):
    return jsonify({"error": "Request body exceeds the 16 KB limit"}), 413


@app.route("/")
def home():
    return send_from_directory(FRONTEND_DIR, "index.html")

@app.route("/<path:filename>")
def serve_frontend(filename):
    if filename not in FRONTEND_FILES:
        abort(404)
    response = send_from_directory(FRONTEND_DIR, filename)
    if filename == "scanner.js":
        # The score conversion is correctness-sensitive; avoid stale browser copies.
        response.headers["Cache-Control"] = "no-store"
    return response


# DASHBOARD STATISTICS
ALLOWED_DASHBOARD_PERIODS = {"today", "7d", "30d", "all"}


def _dashboard_period():
    period = request.args.get("period", "all")
    if period not in ALLOWED_DASHBOARD_PERIODS:
        return None, (jsonify({"error": "period must be today, 7d, 30d, or all"}), 400)
    return period, None


def _period_sql(period):
    return {
        "today": "created_at >= datetime('now', 'start of day')",
        "7d": "created_at >= datetime('now', '-7 days')",
        "30d": "created_at >= datetime('now', '-30 days')",
        "all": "1 = 1",
    }[period]


@app.route("/api/dashboard/stats", methods=["GET"])
def dashboard_stats():
    period, error = _dashboard_period()
    if error:
        return error
    stats = get_scan_statistics(period)
    return jsonify(stats)


# RISK DISTRIBUTION
@app.route("/api/dashboard/risk", methods=["GET"])
def risk_distribution():
    period, error = _dashboard_period()
    if error:
        return error
    period_sql = _period_sql(period)
    connection = get_connection()
    try:
        rows = connection.execute(f"""
            SELECT risk, COUNT(*) as count
            FROM scans
            WHERE {period_sql}
            GROUP BY risk
        """).fetchall()
    finally:
        connection.close()

    total = sum(row["count"] for row in rows)

    risks = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0
    }

    for row in rows:
        risks[row["risk"]] = row["count"]

    result = {}

    for risk, count in risks.items():
        result[risk] = round(
            (count / total) * 100, 1
        ) if total else 0

    return jsonify(result)


# THREAT TYPE STATISTICS
@app.route("/api/dashboard/threats", methods=["GET"])
def threat_statistics():
    period, error = _dashboard_period()
    if error:
        return error
    period_sql = _period_sql(period)
    connection = get_connection()
    try:
        rows = connection.execute(f"""
            SELECT threat_type, COUNT(*) as count
            FROM scans
            WHERE status = 'Threat' AND {period_sql}
            GROUP BY threat_type
        """).fetchall()
    finally:
        connection.close()

    return jsonify([
        {
            "threat_type": row["threat_type"],
            "count": row["count"]
        }
        for row in rows
    ])


# RECENT SCAN ACTIVITY
@app.route("/api/scans", methods=["GET"])
def recent_scans():
    scans = get_all_scans()
    if request.args.get("limit", "10") == "all":
        return jsonify(scans)
    return jsonify(scans[:10])


# LATEST DETECTED THREATS
@app.route("/api/threats", methods=["GET"])
def latest_threats():
    complete = request.args.get("limit", "10") == "all"
    limit_sql = "" if complete else "LIMIT 10"
    connection = get_connection()
    try:
        rows = connection.execute(f"""
            SELECT * FROM scans
            WHERE status = 'Threat'
            ORDER BY created_at DESC
            {limit_sql}
        """).fetchall()
    finally:
        connection.close()

    return jsonify([dict(row) for row in rows])


# SAVE A NEW SCAN
@app.route("/api/scans", methods=["POST"])
def save_scan():

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "A JSON object is required"}), 400

    message = data.get("message")
    channel = data.get("channel")
    sender = data.get("sender")

    # Validate required fields
    if not isinstance(message, str) or not message.strip():
        return jsonify({
            "error": "Message must be a non-empty string"
        }), 400

    if len(message) > 10000:
        return jsonify({"error": "Message must be 10,000 characters or fewer"}), 400

    if not isinstance(channel, str) or channel not in {"SMS", "Email", "URL", "WhatsApp"}:
        return jsonify({"error": "Channel must be SMS, Email, URL, or WhatsApp"}), 400

    if sender is not None and (not isinstance(sender, str) or len(sender) > 254):
        return jsonify({"error": "Sender must be a string of 254 characters or fewer"}), 400

    # Analyse the message automatically
    analysis = analyze_message(
        message,
        sender=sender,
        channel=channel
    )

    # Get analysis results
    risk = analysis["risk"]
    status = analysis["status"]
    threat_type = analysis["threat_type"]

    # Save scan to database
    scan_id = add_scan(
        message,
        channel,
        risk,
        status,
        threat_type,
        sender
    )

    return jsonify({
        "message": "Scan analysed and saved successfully",
        "scan_id": scan_id,
        "analysis": analysis
    }), 201


FEEDBACK_TYPES = {"False Positive", "False Negative", "Incorrect Risk Level", "Other", "Missed Threat"}
REVIEW_STATUSES = {"Reviewed", "Resolved"}


@app.route("/api/feedback", methods=["POST"])
def submit_feedback():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "A JSON object is required"}), 400

    scan_id = data.get("scan_id")
    feedback_type = data.get("feedback_type")
    explanation = data.get("explanation")
    email = data.get("email")
    if scan_id is not None and (isinstance(scan_id, bool) or not isinstance(scan_id, int) or scan_id < 1):
        return jsonify({"error": "scan_id must be a positive integer when provided"}), 400
    if not isinstance(feedback_type, str) or feedback_type not in FEEDBACK_TYPES:
        return jsonify({"error": "Select a valid feedback type"}), 400
    if email is not None:
        if not isinstance(email, str):
            return jsonify({"error": "Email must be a string when provided"}), 400
        email = email.strip() or None
        if email is not None and (len(email) > 254 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email)):
            return jsonify({"error": "Enter a valid email address"}), 400
    if not isinstance(explanation, str) or not explanation.strip():
        return jsonify({"error": "Explanation must be a non-empty string"}), 400
    if len(explanation) > 2000:
        return jsonify({"error": "Explanation must be 2,000 characters or fewer"}), 400

    try:
        feedback = add_feedback(scan_id, feedback_type, explanation.strip(), email=email)
    except UnknownScanError:
        return jsonify({"error": "The referenced scan does not exist"}), 404
    except DuplicateFeedbackError:
        return jsonify({"error": "An identical feedback submission already exists"}), 409

    # Do not echo the user's private explanation through the public response.
    response = jsonify({
        "message": "Feedback submitted for human review",
        "feedback_id": feedback["id"],
        "scan_id": feedback["scan_id"],
        "feedback_type": feedback["feedback_type"],
        "submitted_at": feedback["created_at"],
        "review_status": feedback["review_status"],
    })
    response.headers["Cache-Control"] = "no-store"
    return response, 201


def _review_access_allowed():
    if request.remote_addr in {"127.0.0.1", "::1"}:
        return True
    configured_token = os.environ.get("TRUSTLENS_REVIEW_TOKEN", "")
    if len(configured_token) < 32:
        return False
    authorization = request.headers.get("Authorization", "")
    scheme, _, supplied_token = authorization.partition(" ")
    return scheme.lower() == "bearer" and hmac.compare_digest(supplied_token, configured_token)


def _require_review_access():
    if not _review_access_allowed():
        return jsonify({"error": "Feedback review is available only locally or with a configured review token"}), 403
    return None


@app.route("/api/feedback/review", methods=["GET"])
def review_feedback_queue():
    denied = _require_review_access()
    if denied:
        return denied
    response = jsonify({"feedback": get_feedback_queue()})
    response.headers["Cache-Control"] = "no-store"
    return response


@app.route("/api/feedback/<int:feedback_id>/review", methods=["PATCH"])
def review_feedback(feedback_id):
    denied = _require_review_access()
    if denied:
        return denied
    data = request.get_json(silent=True)
    review_status = data.get("review_status") if isinstance(data, dict) else None
    if not isinstance(review_status, str) or review_status not in REVIEW_STATUSES:
        return jsonify({"error": "review_status must be Reviewed or Resolved"}), 400
    updated = update_feedback_status(feedback_id, review_status)
    if updated is None:
        return jsonify({"error": "Feedback record not found or already resolved"}), 404
    response = jsonify({"feedback": updated})
    response.headers["Cache-Control"] = "no-store"
    return response


# DASHBOARD SEARCH API
@app.route("/api/search", methods=["GET"])
def search_scans():
    query = request.args.get("q", "").strip()

    if not query:
        return jsonify({
            "results": [],
            "count": 0
        })

    connection = get_connection()
    search_term = f"%{query}%"
    try:
        rows = connection.execute("""
            SELECT *
            FROM scans
            WHERE message LIKE ?
               OR channel LIKE ?
               OR risk LIKE ?
               OR status LIKE ?
               OR threat_type LIKE ?
               OR sender LIKE ?
            ORDER BY created_at DESC
            LIMIT 50
        """, (
            search_term,
            search_term,
            search_term,
            search_term,
            search_term,
            search_term
        )).fetchall()
    finally:
        connection.close()

    results = [dict(row) for row in rows]

    return jsonify({
        "results": results,
        "count": len(results)
    })

# START SERVER
if __name__ == "__main__":
    debug_enabled = os.environ.get("TRUSTLENS_DEBUG", "").lower() in {"1", "true", "yes"}
    app.run(debug=debug_enabled, port=5000)
