#!/usr/bin/env python3
"""
Isolated unit tests for authentication, RBAC governance, email verification
tokens, case protection, and forensic audit logging in server/db.py.
Uses a temporary SQLite database per test so server/forensics.db is untouched.
"""

import os
import sys
import time
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import db  # noqa: E402


class TestAuthRbacAndEmailVerification(unittest.TestCase):
    def setUp(self):
        self._orig_db_file = db.DB_FILE
        self._tmpdir = tempfile.TemporaryDirectory()
        db.DB_FILE = os.path.join(self._tmpdir.name, "test_forensics.db")
        db.init_db()

    def tearDown(self):
        db.DB_FILE = self._orig_db_file
        self._tmpdir.cleanup()

    def test_registration_normalizes_email_and_enforces_least_privilege(self):
        res = db.register_user(
            "  Elena Vance  ",
            "  Elena.Vance@Forensics.Local  ",
            "Strong@Pass123",
            requested_role="admin",
        )
        self.assertEqual(res["status"], "success")
        user = res["user"]
        self.assertEqual(user["name"], "Elena Vance")
        self.assertEqual(user["email"], "elena.vance@forensics.local")
        self.assertEqual(user["role"], "viewer")
        self.assertFalse(user["email_verified"])

        # Case-insensitive duplicate rejection
        dup = db.register_user("Elena Duplicate", "ELENA.VANCE@forensics.local", "Strong@Pass123")
        self.assertEqual(dup["status"], "error")
        self.assertEqual(dup["code"], "EMAIL_EXISTS")

        # Audit record present
        actions = [row["action"] for row in db.get_audit_trail(limit=25)]
        self.assertIn("USER_REGISTERED", actions)

    def test_password_policy_enforces_all_five_rules(self):
        weak_passwords = [
            "Short@1",            # < 8 chars
            "nouppercase@123",    # missing uppercase
            "NOLOWERCASE@123",    # missing lowercase
            "NoNumber@Pass",      # missing digit
            "NoSpecial1234",      # missing special char
        ]
        for idx, pw in enumerate(weak_passwords):
            res = db.register_user(f"Policy User {idx}", f"policy{idx}@forensics.local", pw)
            self.assertEqual(res["status"], "error", f"Expected weak password '{pw}' to fail")
            self.assertEqual(res["code"], "VALIDATION_ERROR")

    def test_authenticate_user_success_and_generic_failures(self):
        reg = db.register_user("Analyst One", "analyst1@forensics.local", "Audit@Pass99")
        self.assertEqual(reg["status"], "success")

        ok = db.authenticate_user("  ANALYST1@forensics.local ", "Audit@Pass99")
        self.assertEqual(ok["status"], "success")
        self.assertEqual(ok["user"]["email"], "analyst1@forensics.local")

        bad_pw = db.authenticate_user("analyst1@forensics.local", "Wrong@Pass99")
        unknown = db.authenticate_user("missing.user@forensics.local", "Wrong@Pass99")
        self.assertEqual(bad_pw["status"], "error")
        self.assertEqual(unknown["status"], "error")
        self.assertEqual(bad_pw["code"], "INVALID_CREDENTIALS")
        self.assertEqual(unknown["code"], "INVALID_CREDENTIALS")
        self.assertEqual(bad_pw["message"], unknown["message"])

        actions = [row["action"] for row in db.get_audit_trail(limit=25)]
        self.assertIn("USER_LOGIN", actions)

    def test_email_verification_token_hashed_single_use_and_audit(self):
        reg = db.register_user("Verify Target", "verify.me@forensics.local", "Verify@Pass12")
        user_id = reg["user"]["id"]

        issued = db.create_verification_token(user_id, ttl_seconds=900)
        self.assertEqual(issued["status"], "success")
        raw_token = issued["token"]
        self.assertGreaterEqual(len(raw_token), 32)

        # Ensure raw token is NOT stored in plaintext; SHA-256 hash IS stored
        conn = db.get_connection()
        cur = conn.cursor()
        cur.execute("SELECT token_hash FROM email_verification_tokens WHERE user_id = ?;", (user_id,))
        stored_hashes = [r["token_hash"] for r in cur.fetchall()]
        conn.close()
        self.assertNotIn(raw_token, stored_hashes)
        self.assertIn(db.hash_verification_token(raw_token), stored_hashes)

        # First verification succeeds
        verified = db.verify_email_token(raw_token)
        self.assertEqual(verified["status"], "success")
        self.assertTrue(verified["user"]["email_verified"])
        self.assertIsNotNone(verified["user"]["email_verified_at"])

        # Replay of the same token is blocked
        replay = db.verify_email_token(raw_token)
        self.assertEqual(replay["status"], "error")
        self.assertEqual(replay["code"], "TOKEN_USED")

        # Re-issuing for an already verified account returns ALREADY_VERIFIED
        reissue = db.create_verification_token(user_id, ttl_seconds=900)
        self.assertEqual(reissue["status"], "error")
        self.assertEqual(reissue["code"], "ALREADY_VERIFIED")

        actions = [row["action"] for row in db.get_audit_trail(limit=30)]
        self.assertIn("EMAIL_VERIFICATION_ISSUED", actions)
        self.assertIn("EMAIL_VERIFIED", actions)

    def test_email_verification_token_rotation_and_expiration(self):
        reg = db.register_user("Expiry Target", "expiry.me@forensics.local", "Expiry@Pass12")
        user_id = reg["user"]["id"]

        tok1 = db.create_verification_token(user_id, ttl_seconds=900)["token"]
        tok2 = db.create_verification_token(user_id, ttl_seconds=900)["token"]

        # Issuing token #2 invalidates token #1
        res1 = db.verify_email_token(tok1)
        self.assertEqual(res1["status"], "error")
        self.assertEqual(res1["code"], "TOKEN_USED")

        # Force token #2 expiration in SQLite
        conn = db.get_connection()
        cur = conn.cursor()
        cur.execute(
            "UPDATE email_verification_tokens SET expires_at = ? WHERE token_hash = ?;",
            (int(time.time()) - 10, db.hash_verification_token(tok2)),
        )
        conn.commit()
        conn.close()

        res2 = db.verify_email_token(tok2)
        self.assertEqual(res2["status"], "error")
        self.assertEqual(res2["code"], "TOKEN_EXPIRED")

        # Confirm expired token was marked used and audited
        conn = db.get_connection()
        cur = conn.cursor()
        cur.execute(
            "SELECT used_at FROM email_verification_tokens WHERE token_hash = ?;",
            (db.hash_verification_token(tok2),),
        )
        self.assertIsNotNone(cur.fetchone()["used_at"])
        conn.close()

        actions = [row["action"] for row in db.get_audit_trail(limit=30)]
        self.assertIn("EMAIL_VERIFICATION_EXPIRED", actions)

    def test_change_password_policy_old_pw_and_reuse_rejection(self):
        reg = db.register_user("Rotate User", "rotate@forensics.local", "Initial@Pass1")
        user_id = reg["user"]["id"]

        bad_old = db.change_user_password(user_id, "WrongOld@1", "Updated@Pass2")
        self.assertEqual(bad_old["status"], "error")

        weak_new = db.change_user_password(user_id, "Initial@Pass1", "weak")
        self.assertEqual(weak_new["status"], "error")
        self.assertEqual(weak_new["code"], "VALIDATION_ERROR")

        same_pw = db.change_user_password(user_id, "Initial@Pass1", "Initial@Pass1")
        self.assertEqual(same_pw["status"], "error")
        self.assertEqual(same_pw["code"], "VALIDATION_ERROR")

        rotated = db.change_user_password(user_id, "Initial@Pass1", "Rotated@Pass2")
        self.assertEqual(rotated["status"], "success")

        self.assertEqual(db.authenticate_user("rotate@forensics.local", "Initial@Pass1")["status"], "error")
        self.assertEqual(db.authenticate_user("rotate@forensics.local", "Rotated@Pass2")["status"], "success")

        actions = [row["action"] for row in db.get_audit_trail(limit=30)]
        self.assertIn("PASSWORD_CHANGED", actions)

    def test_admin_role_update_and_last_admin_protection(self):
        reg = db.register_user("Junior Analyst", "junior@forensics.local", "Junior@Pass1")
        uid = reg["user"]["id"]

        # Reject invalid role
        bad_role = db.update_user_role(uid, "superadmin", "usr_admin", "Dr. Sarah Chen", "admin")
        self.assertEqual(bad_role["status"], "error")

        # Promote to investigator
        promoted = db.update_user_role(uid, "investigator", "usr_admin", "Dr. Sarah Chen", "admin")
        self.assertEqual(promoted["status"], "success")
        self.assertEqual(promoted["user"]["role"], "investigator")

        # Block demoting the sole administrator
        demote_last = db.update_user_role("usr_admin", "viewer", "usr_admin", "Dr. Sarah Chen", "admin")
        self.assertEqual(demote_last["status"], "error")
        self.assertIn("last remaining Administrator", demote_last["message"])

        actions = [row["action"] for row in db.get_audit_trail(limit=30)]
        self.assertIn("USER_ROLE_UPDATED", actions)

    def test_case_lifecycle_and_last_case_protection(self):
        created = db.create_case({
            "title": "Audit Verification Case",
            "incidentType": "Credential Stuffing",
            "description": "Synthetic test case for lifecycle checks.",
            "entities": [{"id": "NodeA", "name": "Host A", "type": "device"}],
            "relations": [],
            "actor_id": "usr_investigator",
            "actor_name": "Det. Alex Vance",
            "actor_role": "investigator",
        })
        self.assertEqual(created["status"], "success")
        case_id = created["case"]["id"]

        cloned = db.clone_case({
            "source_case_id": case_id,
            "actor_id": "usr_investigator",
            "actor_name": "Det. Alex Vance",
            "actor_role": "investigator",
        })
        self.assertEqual(cloned["status"], "success")
        cloned_id = cloned["case"]["id"]

        # Delete created, cloned, and two canonical seeded cases leaving exactly 1 case
        for cid in (case_id, cloned_id, "case-ransomware", "case-crypto"):
            del_res = db.delete_case({
                "case_id": cid,
                "actor_id": "usr_admin",
                "actor_name": "Dr. Sarah Chen",
                "actor_role": "admin",
            })
            self.assertEqual(del_res["status"], "success")

        # Last remaining case cannot be deleted
        last_res = db.delete_case({
            "case_id": "case-darkvault",
            "actor_id": "usr_admin",
            "actor_name": "Dr. Sarah Chen",
            "actor_role": "admin",
        })
        self.assertEqual(last_res["status"], "error")
        self.assertEqual(last_res["code"], "LAST_CASE_PROTECTED")

        actions = [row["action"] for row in db.get_audit_trail(limit=30)]
        self.assertIn("CREATE_CASE", actions)
        self.assertIn("CLONE_CASE", actions)
        self.assertIn("DELETE_CASE", actions)

    def test_seed_demo_data_restores_canonicals_and_preserves_custom_cases(self):
        # Create a custom investigator case that must survive a demo seed/reset
        custom = db.create_case({
            "title": "Preserved Custom Investigation",
            "incidentType": "Cloud Account Compromise",
            "description": "Custom case that must remain intact when demo data is restored.",
            "entities": [{"id": "CustomHost", "name": "Custom Host 01", "type": "device"}],
            "relations": [],
            "actor_id": "usr_investigator",
            "actor_name": "Det. Alex Vance",
            "actor_role": "investigator",
        })
        self.assertEqual(custom["status"], "success")
        custom_id = custom["case"]["id"]

        # Delete one canonical case and mutate another to verify clean restoration
        del_res = db.delete_case({
            "case_id": "case-ransomware",
            "actor_id": "usr_admin",
            "actor_name": "Dr. Sarah Chen",
            "actor_role": "admin",
        })
        self.assertEqual(del_res["status"], "success")

        conn = db.get_connection()
        cur = conn.cursor()
        cur.execute(
            "UPDATE cases SET title = ?, description = ? WHERE id = ?;",
            ("Tampered DarkVault Title", "Modified during demo", "case-darkvault"),
        )
        cur.execute("DELETE FROM entities WHERE case_id = ?;", ("case-darkvault",))
        conn.commit()
        conn.close()

        # Trigger safe demo seed / reset
        seeded = db.seed_demo_data({
            "actor_id": "usr_investigator",
            "actor_name": "Det. Alex Vance",
            "actor_role": "investigator",
        })
        self.assertEqual(seeded["status"], "success")
        self.assertEqual(
            seeded["restored_case_ids"],
            ["case-darkvault", "case-ransomware", "case-crypto"],
        )
        self.assertEqual(seeded["preserved_custom_cases"], 1)
        self.assertEqual(seeded["total_cases"], 4)

        by_id = {c["id"]: c for c in seeded["restored_cases"]}
        self.assertEqual(len(by_id["case-darkvault"]["entities"]), 7)
        self.assertEqual(len(by_id["case-darkvault"]["relations"]), 6)
        self.assertEqual(len(by_id["case-ransomware"]["entities"]), 7)
        self.assertEqual(len(by_id["case-ransomware"]["relations"]), 6)
        self.assertTrue(
            any(e["id"] == "Workstation1" and e["name"] == "Workstation FIN-01" for e in by_id["case-ransomware"]["entities"])
        )
        self.assertEqual(len(by_id["case-crypto"]["entities"]), 6)
        self.assertEqual(len(by_id["case-crypto"]["relations"]), 5)

        # Verify custom case is still untouched in SQLite
        conn = db.get_connection()
        cur = conn.cursor()
        cur.execute("SELECT title FROM cases WHERE id = ?;", (custom_id,))
        row = cur.fetchone()
        conn.close()
        self.assertIsNotNone(row)
        self.assertEqual(row["title"], "Preserved Custom Investigation")

        # Verify audit trail includes DEMO_DATA_SEEDED and SYSTEM_INITIALIZATION
        actions = [r["action"] for r in db.get_audit_trail(limit=50)]
        self.assertIn("DEMO_DATA_SEEDED", actions)
        self.assertIn("SYSTEM_INITIALIZATION", actions)

    def test_docx_text_extractor_and_archive_safety_guards(self):
        import io
        import zipfile
        import doc_extract

        # Build a valid minimal DOCX in memory
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(
                "word/document.xml",
                (
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                    '<w:body>'
                    '<w:p><w:r><w:t>Official Incident Report: Case Meridian</w:t></w:r></w:p>'
                    '<w:p><w:r><w:t>Suspect Viktor Hale accessed FIN-DB-02 from 198.51.100.84.</w:t></w:r></w:p>'
                    '</w:body></w:document>'
                ),
            )
        extracted = doc_extract.extract_docx_text(buf.getvalue())
        self.assertIn("Official Incident Report: Case Meridian", extracted)
        self.assertIn("198.51.100.84", extracted)

        # Reject non-ZIP corrupted payloads
        with self.assertRaises(ValueError):
            doc_extract.extract_docx_text(b"not a valid zip archive")

        # Reject archives without readable XML document body
        empty_zip = io.BytesIO()
        with zipfile.ZipFile(empty_zip, "w") as zf:
            zf.writestr("random.txt", "hello")
        with self.assertRaises(ValueError):
            doc_extract.extract_docx_text(empty_zip.getvalue())

    def test_pdf_text_extractor_and_safety_guards(self):
        import zlib
        import doc_extract

        # Build a valid minimal PDF with a FlateDecode text stream
        stream_content = (
            b"BT /F1 12 Tf (OFFICIAL INCIDENT REPORT IR-2026-429: Payroll Exfiltration) Tj "
            b"[(Suspect Viktor Hale accessed ) -10 (FIN-DB-02 from 198.51.100.84)] TJ ET"
        )
        compressed = zlib.compress(stream_content)
        pdf_bytes = (
            b"%PDF-1.4\n"
            b"1 0 obj << /Title (Case Meridian 429 Test) >> endobj\n"
            b"2 0 obj << /Filter /FlateDecode /Length "
            + str(len(compressed)).encode("ascii")
            + b" >>\nstream\n"
            + compressed
            + b"\nendstream\nendobj\n%%EOF\n"
        )

        extracted = doc_extract.extract_pdf_text(pdf_bytes)
        self.assertIn("Case Meridian 429 Test", extracted)
        self.assertIn("IR-2026-429", extracted)
        self.assertIn("198.51.100.84", extracted)
        self.assertIn("FIN-DB-02", extracted)

        # Reject non-PDF spoofed payload
        with self.assertRaises(ValueError):
            doc_extract.extract_pdf_text(b"NOT_A_PDF_HEADER")


if __name__ == "__main__":
    unittest.main(verbosity=2)


