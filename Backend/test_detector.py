import unittest
import json
from pathlib import Path

from detector import analyze_message


class DetectorFalsePositiveTests(unittest.TestCase):
    """Legitimate notices should not be treated as credential phishing."""

    def test_english_otp_notice_is_low_risk(self):
        result = analyze_message("Your OTP is 4829. Do not share it with anyone.", "bank.example")
        self.assertEqual(result["risk"], "Low")
        self.assertNotIn("Credential Requests", result["threat_type"])

    def test_english_security_warning_is_not_a_credential_request(self):
        result = analyze_message(
            "We will never ask you to share your password or OTP.",
            "security.example",
        )
        self.assertNotIn("Credential Requests", result["threat_type"])
        self.assertEqual(result["risk"], "Low")

    def test_hindi_otp_notice_is_low_risk(self):
        result = analyze_message(
            "आपका OTP 4829 है। इसे किसी के साथ साझा न करें।",
            "bank.example",
        )
        self.assertEqual(result["risk"], "Low")
        self.assertNotIn("Credential Requests", result["threat_type"])

    def test_known_brand_receipt_with_exact_sender_domain_is_low_risk(self):
        result = analyze_message(
            "PayPal payment received. No action is required.",
            "Service <receipt@paypal.com>",
        )
        self.assertEqual(result["risk"], "Low")
        self.assertNotIn("Brand Impersonation", result["threat_type"])

    def test_ordinary_link_alone_is_not_phishing(self):
        result = analyze_message("Read the article at https://example.invalid/news", "news.example")
        self.assertEqual(result["risk"], "Low")
        self.assertNotIn("Phishing Links", result["threat_type"])

    def test_benign_link_is_not_flagged_without_sensitive_call_to_action(self):
        result = analyze_message(
            "The event details are available at https://example.invalid/event",
            "events.example",
        )
        self.assertEqual(result["risk"], "Low")
        self.assertNotIn("Phishing Links", result["threat_type"])


class DetectorFalseNegativeTests(unittest.TestCase):
    """Representative English, Hindi, Hinglish and URL attacks should surface."""

    def test_english_credential_and_brand_lookalike_attack(self):
        result = analyze_message(
            "Urgent: Your PayPal account will be blocked. Enter your password at https://paypal-login.invalid/verify",
            "",
        )
        self.assertEqual(result["risk"], "Critical")
        self.assertIn("Credential Requests", result["threat_type"])
        self.assertIn("Brand Impersonation", result["threat_type"])
        self.assertTrue(result["reasons"])

    def test_account_verification_link_is_flagged_even_without_url_obfuscation(self):
        result = analyze_message(
            "Verify your account at https://example.invalid/account",
            "alerts@example.invalid",
        )
        self.assertIn("Phishing Links", result["threat_type"])
        self.assertGreaterEqual(result["score"], 20)

    def test_sender_domain_mismatch_with_sensitive_action(self):
        result = analyze_message(
            "PayPal urgent: enter your OTP now to restore your account.",
            "alerts@paypal-security.invalid",
        )
        self.assertIn("Brand Impersonation", result["threat_type"])
        self.assertIn("exactly match", " ".join(result["reasons"]))
        self.assertGreaterEqual(result["score"], 40)

    def test_hindi_credential_phishing_is_detected(self):
        result = analyze_message(
            "तुरंत अपना OTP भेजें, वरना आपका बैंक खाता बंद हो जाएगा।",
            None,
        )
        self.assertIn("Credential Requests", result["threat_type"])
        self.assertIn("Suspicious Urgency", result["threat_type"])
        self.assertGreaterEqual(result["score"], 40)

    def test_hinglish_credential_phishing_is_detected(self):
        result = analyze_message(
            "Urgent: aapka account block ho jayega, apna OTP bheje warna access band.",
            None,
        )
        self.assertIn("Credential Requests", result["threat_type"])
        self.assertIn("Suspicious Urgency", result["threat_type"])
        self.assertGreaterEqual(result["score"], 40)

    def test_hinglish_financial_request_is_evidence(self):
        result = analyze_message("Aaj hi paise bhejo, warna account band ho jayega.", "support.example")
        self.assertIn("Financial Fraud", result["threat_type"])
        self.assertGreaterEqual(result["score"], 20)

    def test_deceptive_domain_uses_exact_host_comparison(self):
        result = analyze_message(
            "PayPal: click to verify at https://paypal.com.attacker.invalid/login",
            "alerts@paypal.com.attacker.invalid",
        )
        self.assertIn("Brand Impersonation", result["threat_type"])
        self.assertIn("not an exact trusted domain", " ".join(result["reasons"]))

    def test_similar_but_not_equal_sender_domain_is_not_trusted(self):
        result = analyze_message(
            "PayPal urgent: enter your OTP to unlock access.",
            "security@notpaypal.com",
        )
        self.assertIn("Brand Impersonation", result["threat_type"])

    def test_ip_url_is_evidence(self):
        result = analyze_message("Open http://192.0.2.10/login now", "sender.example")
        self.assertIn("Phishing Links", result["threat_type"])
        self.assertIn("IP address", " ".join(result["reasons"]))

    def test_url_user_info_is_evidence(self):
        result = analyze_message(
            "Verify at https://paypal.com@evil.invalid/login",
            "sender.example",
        )
        self.assertIn("Phishing Links", result["threat_type"])
        self.assertIn("disguise its destination", " ".join(result["reasons"]))

    def test_punycode_host_is_evidence(self):
        result = analyze_message("Open https://xn--pple-43d.invalid/login", "sender.example")
        self.assertIn("Phishing Links", result["threat_type"])
        self.assertIn("punycode", " ".join(result["reasons"]))

    def test_shortener_is_cautioned_without_fetching(self):
        result = analyze_message("Review this link: https://bit.ly/abc123", "sender.example")
        self.assertIn("Phishing Links", result["threat_type"])
        self.assertIn("shortened link", " ".join(result["reasons"]))


class DetectorContractTests(unittest.TestCase):
    def test_scores_and_classification_agree_for_all_four_risk_tiers(self):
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
        for expected_tier, message, sender, expected_score in cases:
            with self.subTest(tier=expected_tier):
                result = analyze_message(message, sender)
                self.assertEqual(result["risk"], expected_tier)
                self.assertEqual(result["score"], expected_score)
                self.assertEqual(result["score_scale"], 100)
                self.assertGreaterEqual(result["score"], 0)
                self.assertLessEqual(result["score"], 100)

    def test_output_contract_and_0_to_100_score(self):
        result = analyze_message("Urgent: transfer money now", "sender.example", "SMS")
        self.assertEqual(result["score_scale"], 100)
        self.assertGreaterEqual(result["score"], 0)
        self.assertLessEqual(result["score"], 100)
        for field in ("risk", "status", "score", "threat_type", "reasons", "recommendation", "sender", "channel"):
            self.assertIn(field, result)
        self.assertTrue(result["recommendation"])

    def test_suspicious_guidance_is_concise_and_uses_independent_verification(self):
        result = analyze_message("Urgent: transfer money immediately", "sender.example")
        self.assertIn("do not open links", result["recommendation"].lower())
        self.assertIn("upi pin", result["recommendation"].lower())
        self.assertIn("official app", result["recommendation"].lower())

    def test_score_is_capped_at_one_hundred(self):
        result = analyze_message(
            "PayPal urgent: enter your OTP and pay the fee at https://paypal-login.invalid and https://bit.ly/abc",
            "alerts@paypal-security.invalid",
        )
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["risk"], "Critical")

    def test_missing_sender_alone_does_not_raise_risk_tier(self):
        result = analyze_message("Meeting notes attached.", None)
        self.assertEqual(result["score"], 3)
        self.assertEqual(result["risk"], "Low")
        self.assertEqual(result["status"], "Safe")

    def test_unknown_sender_domain_does_not_match_brand_by_substring(self):
        result = analyze_message(
            "PayPal payment received; no action needed.",
            "alerts@notpaypal.com",
        )
        self.assertNotIn("Brand Impersonation", result["threat_type"])

    def test_exact_evidence_is_a_verbatim_message_excerpt(self):
        message = "Your account will be blocked today. Share your OTP immediately."
        result = analyze_message(message, "alerts@unknown.invalid")
        self.assertIn("evidence", result)
        for item in result["evidence"]:
            if item["matched_text"] is not None:
                self.assertEqual(message[item["start"]:item["end"]], item["matched_text"])
        credential = next(item for item in result["evidence"] if item["signal"] == "credential_request")
        self.assertEqual(credential["matched_text"], "Share your OTP")
        self.assertTrue(credential["explanation"])
        self.assertGreater(credential["risk_contribution"], 0)

    def test_missing_provenance_is_explicit_and_not_quoted_as_message_text(self):
        result = analyze_message("Meeting notes attached.", None)
        provenance = next(item for item in result["evidence"] if item["signal"] == "missing_provenance")
        self.assertIsNone(provenance["matched_text"])
        self.assertEqual(provenance["source"], "sender_input")
        self.assertIn("cannot authenticate", provenance["explanation"])

    def test_hinglish_and_hindi_evidence_uses_original_characters(self):
        hindi = "तुरंत अपना OTP भेजें, वरना आपका बैंक खाता बंद हो जाएगा।"
        result = analyze_message(hindi)
        self.assertTrue(any(item["signal"] == "credential_request" and item["matched_text"] in hindi for item in result["evidence"]))
        hinglish = "Turant apna OTP bhejo warna account block ho jayega."
        result = analyze_message(hinglish)
        self.assertTrue(any(item["signal"] == "credential_request" and item["matched_text"] in hinglish for item in result["evidence"]))

    def test_normal_urgency_payment_and_otp_mentions_are_not_threats(self):
        for message in (
            "Hurry, the bus leaves in five minutes.",
            "Payment received. Thank you for shopping.",
            "Your OTP is 5531. Never share it with anyone.",
        ):
            with self.subTest(message=message):
                result = analyze_message(message, "notify@example.org")
                self.assertEqual(result["status"], "Safe")

    def test_response_retains_phase_two_analysis_contract(self):
        analysis = analyze_message("Urgent: share your OTP now", "sender.example", "SMS")
        for field in ("risk", "status", "score", "score_scale", "threat_type", "reasons", "recommendation", "sender", "channel", "evidence"):
            self.assertIn(field, analysis)
        wrapped = {"message": "Scan analysed and saved successfully", "scan_id": 999, "analysis": analysis}
        self.assertEqual(wrapped["analysis"]["score_scale"], 100)
        self.assertEqual(wrapped["scan_id"], 999)

    def test_synthetic_dataset_is_balanced_diverse_and_never_database_seeded(self):
        dataset = Path(__file__).parent / "data" / "synthetic_messages.jsonl"
        records = [json.loads(line) for line in dataset.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertGreaterEqual(len(records), 60)
        self.assertLessEqual(len(records), 80)
        self.assertEqual(len({record["id"] for record in records}), len(records))
        self.assertEqual({record["language"] for record in records}, {"English", "Hindi", "Hinglish"})
        self.assertEqual({record["channel"] for record in records}, {"SMS", "Email", "WhatsApp"})
        self.assertEqual(sum(record["expected_label"] == "Benign" for record in records), len(records) // 2)


if __name__ == "__main__":
    unittest.main()
