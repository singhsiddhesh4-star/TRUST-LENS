
from database import initialize_database, get_connection, add_scan

initialize_database()

# Check whether sample data already exists
connection = get_connection()
existing = connection.execute(
    "SELECT COUNT(*) FROM scans"
).fetchone()[0]
connection.close()

if existing > 0:
    print("Sample data already exists. No duplicates added.")
    raise SystemExit

sample_scans = [
    # Safe messages
    ("Your OTP is 4829. Do not share it.", "SMS", "Low", "Safe", None, "Bank"),
    ("Your order has been shipped.", "Email", "Low", "Safe", None, "Amazon"),
    ("Your appointment is confirmed.", "WhatsApp", "Low", "Safe", None, "Clinic"),
    ("Your salary has been credited.", "SMS", "Low", "Safe", None, "Employer"),
    ("Your exam timetable is available.", "Email", "Low", "Safe", None, "College"),
    ("Your payment was successful.", "SMS", "Low", "Safe", None, "Bank"),
    ("Your subscription has been renewed.", "Email", "Low", "Safe", None, "Service"),
    ("Your parcel will arrive today.", "SMS", "Low", "Safe", None, "Courier"),
    ("Meeting scheduled for 3 PM.", "WhatsApp", "Low", "Safe", None, "Colleague"),
    ("Electricity bill paid successfully.", "SMS", "Low", "Safe", None, "BESCOM"),

    # Phishing
    ("Your bank account will be blocked. Verify immediately.", "SMS", "Critical", "Threat", "Phishing Links", "Unknown"),
    ("Click here to claim your free reward.", "Email", "High", "Threat", "Phishing Links", "Unknown"),
    ("Urgent: Update your KYC using this link.", "SMS", "Critical", "Threat", "Phishing Links", "Unknown"),
    ("Your account is suspended. Login to restore access.", "Email", "High", "Threat", "Phishing Links", "Unknown"),
    ("You won a lottery! Claim your prize now.", "WhatsApp", "High", "Threat", "Malicious Domains", "Unknown"),

    # Impersonation
    ("This is your bank manager. Send your account details.", "WhatsApp", "High", "Threat", "Impersonation", "Unknown"),
    ("I am from customer support. Share your OTP.", "SMS", "Critical", "Threat", "Impersonation", "Unknown"),
    ("Your college director requests an urgent payment.", "Email", "High", "Threat", "Impersonation", "Unknown"),

    # Credential theft
    ("Enter your password and OTP to avoid account closure.", "Email", "Critical", "Threat", "Credential Requests", "Unknown"),
    ("Confirm your banking PIN immediately.", "SMS", "High", "Threat", "Credential Requests", "Unknown"),
]

for message, channel, risk, status, threat_type, sender in sample_scans:
    add_scan(
        message=message,
        channel=channel,
        risk=risk,
        status=status,
        threat_type=threat_type,
        sender=sender
    )

print("20 sample scans added successfully!")
