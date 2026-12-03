"""Automated unit and HTTP API integration tests for the Library Management System."""

from __future__ import annotations

import http.cookiejar
import json
import os
import sqlite3
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import date

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from db import (  # noqa: E402
    ConflictError,
    LibraryDB,
    NotFoundError,
    UnauthorizedError,
    ValidationError,
    verify_password,
)
from server import create_server  # noqa: E402

STRONG_PW = "LibAdmin#2026!Secure"
NEW_STRONG_PW = "LibAdmin#2027!Updated"


class LibraryDBTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test_library.db")
        self.db = LibraryDB(self.db_path)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_admin_strong_password_scrypt_and_inactive_session_expiry(self) -> None:
        # Weak passwords rejected
        for weak in ["123456", "short", "alllowercase1!", "ALLUPPERCASE1!", "NoDigitsHere!", "NoSpecialChar123", "libraryadmin#1A"]:
            with self.assertRaises(ValidationError):
                self.db.setup_initial_admin("libraryadmin", weak)

        # Create admin with strong password
        admin = self.db.setup_initial_admin("library_admin", STRONG_PW, "Head Librarian")
        self.assertEqual(admin["username"], "library_admin")

        # Cannot re-run initial setup once admin exists
        with self.assertRaises(ConflictError):
            self.db.setup_initial_admin("other_admin", STRONG_PW)

        # Verify password is stored as salted scrypt hash, never plain text
        conn = sqlite3.connect(self.db_path)
        stored_hash = conn.execute("SELECT password_hash FROM admins WHERE id = ?", (admin["id"],)).fetchone()[0]
        conn.close()
        self.assertTrue(stored_hash.startswith("scrypt$"))
        self.assertNotIn(STRONG_PW, stored_hash)
        self.assertTrue(verify_password(STRONG_PW, stored_hash))
        self.assertFalse(verify_password("WrongPassword!1", stored_hash))

        # Authenticate at t=1000 with 60s idle timeout
        token, session_admin = self.db.authenticate_admin("library_admin", STRONG_PW, now=1000.0, idle_timeout_seconds=60)
        self.assertEqual(session_admin["username"], "library_admin")

        # Active request at t=1040 refreshes last_activity_at (sliding window)
        active = self.db.validate_session(token, now=1040.0)
        self.assertEqual(active["username"], "library_admin")

        # Still valid at t=1090 (50s after last activity at 1040)
        self.db.validate_session(token, now=1090.0)

        # Inactive from 1090 to 1160 (70s > 60s) -> automatically expires
        with self.assertRaises(UnauthorizedError) as ctx:
            self.db.validate_session(token, now=1160.0)
        self.assertEqual(ctx.exception.error_code, "SESSION_EXPIRED")

        # Subsequent validation confirms expired session was deleted
        with self.assertRaises(UnauthorizedError):
            self.db.validate_session(token, now=1161.0)

    def test_book_management_crud_search_and_stock(self) -> None:
        b1 = self.db.create_book({"code": "BK-100", "title": "ប្រវត្តិសាស្ត្រខ្មែរ", "author": "ត្រឹង ងា", "total_copies": 3})
        b2 = self.db.create_book({"code": "BK-200", "title": "Clean Architecture", "author": "Robert Martin", "total_copies": 2})
        self.assertEqual(b1["available_copies"], 3)

        with self.assertRaises(ConflictError):
            self.db.create_book({"code": "bk-100", "title": "Duplicate"})

        updated = self.db.update_book(b1["id"], {"title": "ប្រវត្តិសាស្ត្រខ្មែរ (កែសម្រួល)", "total_copies": 5})
        self.assertEqual(updated["title"], "ប្រវត្តិសាស្ត្រខ្មែរ (កែសម្រួល)")
        self.assertEqual(updated["total_copies"], 5)
        self.assertEqual(updated["available_copies"], 5)

        adjusted = self.db.adjust_book_stock(b1["id"], -2)
        self.assertEqual(adjusted["total_copies"], 3)
        self.assertEqual(adjusted["available_copies"], 3)

        by_title = self.db.list_books("Clean")
        self.assertEqual(len(by_title), 1)
        self.assertEqual(by_title[0]["code"], "BK-200")

        by_code = self.db.list_books("BK-100")
        self.assertEqual(len(by_code), 1)
        self.assertEqual(by_code[0]["id"], b1["id"])

        self.db.delete_book(b2["id"])
        with self.assertRaises(NotFoundError):
            self.db.get_book(b2["id"])

    def test_member_management_crud_search_and_history(self) -> None:
        m1 = self.db.create_member({"full_name": "សុខ ដារ៉ា", "phone": "012345678"})
        self.assertEqual(m1["member_code"], "MB-001")

        m2 = self.db.create_member({"member_code": "MB-999", "full_name": "Chanthy", "phone": "077111222"})

        m1_upd = self.db.update_member(m1["id"], {"full_name": "សុខ ដារ៉ាវុធ", "phone": "012999888"})
        self.assertEqual(m1_upd["phone"], "012999888")

        found = self.db.list_members("ដារ៉ាវុធ")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["id"], m1["id"])

        self.db.delete_member(m2["id"])
        with self.assertRaises(NotFoundError):
            self.db.get_member(m2["id"])

    def test_borrow_return_overdue_and_late_fines(self) -> None:
        self.db.update_settings({"fine_per_day": 1500, "currency": "KHR", "default_loan_days": 10})
        book = self.db.create_book({"code": "BK-500", "title": "Python Mastery", "total_copies": 2})
        member = self.db.create_member({"full_name": "Nary", "phone": "098765432"})

        loan = self.db.create_loan(
            {
                "book_id": book["id"],
                "member_id": member["id"],
                "quantity": 1,
                "borrow_date": "2026-11-01",
                "due_date": "2026-11-11",
            }
        )
        self.assertEqual(loan["status"], "borrowed")
        self.assertEqual(self.db.get_book(book["id"])["available_copies"], 1)

        with self.assertRaises(ConflictError):
            self.db.update_book(book["id"], {"total_copies": 0})

        with self.assertRaises(ConflictError):
            self.db.delete_book(book["id"])
        with self.assertRaises(ConflictError):
            self.db.delete_member(member["id"])

        active = self.db.list_loans(filter_mode="active", as_of=date(2026, 11, 15))
        self.assertEqual(len(active), 1)
        overdue = self.db.list_loans(filter_mode="overdue", as_of=date(2026, 11, 15))
        self.assertEqual(len(overdue), 1)
        self.assertEqual(overdue[0]["current_late_days"], 4)
        self.assertEqual(overdue[0]["estimated_fine"], 6000.0)

        with self.assertRaises(ValidationError):
            self.db.create_loan(
                {
                    "book_id": book["id"],
                    "member_id": member["id"],
                    "borrow_date": "2026-11-10",
                    "due_date": "2026-11-05",
                }
            )

        returned = self.db.return_loan(
            loan["id"],
            {"return_date": "2026-11-15", "mark_fine_paid": False},
        )
        self.assertEqual(returned["status"], "returned")
        self.assertEqual(returned["late_days"], 4)
        self.assertEqual(returned["fine_amount"], 6000.0)
        self.assertEqual(returned["fine_paid"], 0)
        self.assertEqual(self.db.get_book(book["id"])["available_copies"], 2)

        with self.assertRaises(ConflictError):
            self.db.delete_member(member["id"])

        paid = self.db.pay_loan_fine(loan["id"], {"paid_date": "2026-11-15"})
        self.assertEqual(paid["fine_paid"], 1)

        history = self.db.get_member_history(member["id"])
        self.assertEqual(len(history["loans"]), 1)
        self.assertEqual(history["loans"][0]["fine_amount"], 6000.0)

        self.db.delete_member(member["id"])
        loans_after = self.db.list_loans()
        self.assertEqual(len(loans_after), 1)
        self.assertEqual(loans_after[0]["member_name_snapshot"], "Nary")


class LibraryHTTPTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db = LibraryDB(os.path.join(self.tmpdir.name, "http_test.db"))
        self.server = create_server(self.db, host="127.0.0.1", port=0, quiet=True)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.cookie_jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cookie_jar))

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.tmpdir.cleanup()

    def _request(self, method: str, path: str, body: dict | None = None, use_cookies: bool = True) -> tuple[int, dict]:
        url = f"http://127.0.0.1:{self.port}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        if body is not None:
            req.add_header("Content-Type", "application/json")
        opener = self.opener if use_cookies else urllib.request.build_opener()
        try:
            with opener.open(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read().decode("utf-8"))

    def test_authorization_protects_member_pii_and_workflow(self) -> None:
        # Static homepage serves HTML
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/", timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            html = resp.read().decode("utf-8")
            self.assertIn("ប្រព័ន្ធគ្រប់គ្រងបណ្ណាល័យ", html)

        # Auth status indicates initial setup needed
        code, status = self._request("GET", "/api/auth/status")
        self.assertEqual(code, 200)
        self.assertTrue(status["needs_setup"])
        self.assertFalse(status["authenticated"])

        # Unauthenticated calls to member records, history, loans, dashboard, settings are blocked (401)
        for method, path, payload in [
            ("GET", "/api/members", None),
            ("POST", "/api/members", {"full_name": "Hacker"}),
            ("GET", "/api/members/1", None),
            ("PUT", "/api/members/1", {"full_name": "Hacker"}),
            ("DELETE", "/api/members/1", None),
            ("GET", "/api/members/1/history", None),
            ("GET", "/api/loans", None),
            ("GET", "/api/dashboard", None),
            ("GET", "/api/settings", None),
            ("POST", "/api/books", {"code": "X", "title": "X"}),
        ]:
            err_code, _ = self._request(method, path, payload, use_cookies=False)
            self.assertEqual(err_code, 401, f"Expected 401 for {method} {path}")

        # Weak password rejected during initial admin setup
        code, _ = self._request("POST", "/api/auth/setup", {"username": "admin", "password": "123"})
        self.assertEqual(code, 400)

        # Initial admin setup succeeds & establishes session cookie
        code, auth_res = self._request(
            "POST",
            "/api/auth/setup",
            {"username": "admin_user", "full_name": "Librarian", "password": STRONG_PW},
        )
        self.assertEqual(code, 201)
        self.assertTrue(auth_res["authenticated"])

        # Second setup attempt rejected
        code, _ = self._request("POST", "/api/auth/setup", {"username": "admin2", "password": STRONG_PW}, use_cookies=False)
        self.assertEqual(code, 409)

        # Authenticated admin can create book, create member with PII, borrow, return, and pay fine
        code, book = self._request("POST", "/api/books", {"code": "BK-01", "title": "Khmer Poetry", "total_copies": 1})
        self.assertEqual(code, 201)

        # Public catalog shows book only (no member data)
        code, pub = self._request("GET", "/api/public/books?q=Khmer", use_cookies=False)
        self.assertEqual(code, 200)
        self.assertEqual(len(pub["books"]), 1)
        self.assertEqual(pub["books"][0]["code"], "BK-01")

        code, member = self._request(
            "POST",
            "/api/members",
            {"full_name": "Dara", "phone": "010203040", "email": "dara@example.com"},
        )
        self.assertEqual(code, 201)

        code, loan = self._request(
            "POST",
            "/api/loans",
            {"book_id": book["id"], "member_id": member["id"], "borrow_date": "2026-11-01", "due_date": "2026-11-05"},
        )
        self.assertEqual(code, 201)

        # Unauthenticated caller still blocked from viewing member details or history
        code, _ = self._request("GET", f"/api/members/{member['id']}", use_cookies=False)
        self.assertEqual(code, 401)
        code, _ = self._request("GET", f"/api/members/{member['id']}/history", use_cookies=False)
        self.assertEqual(code, 401)

        # Authenticated admin can view member history
        code, hist = self._request("GET", f"/api/members/{member['id']}/history")
        self.assertEqual(code, 200)
        self.assertEqual(hist["member"]["phone"], "010203040")
        self.assertEqual(hist["member"]["email"], "dara@example.com")
        self.assertEqual(len(hist["loans"]), 1)

        # Return book 2 days late -> 2000 KHR fine, then pay fine
        code, ret = self._request("POST", f"/api/loans/{loan['id']}/return", {"return_date": "2026-11-07", "mark_fine_paid": False})
        self.assertEqual(code, 200)
        self.assertEqual(ret["late_days"], 2)
        self.assertEqual(ret["fine_amount"], 2000.0)

        code, paid = self._request("POST", f"/api/loans/{loan['id']}/pay-fine", {"paid_date": "2026-11-07"})
        self.assertEqual(code, 200)
        self.assertEqual(paid["fine_paid"], 1)

        # Change admin password
        code, _ = self._request("PUT", "/api/auth/password", {"current_password": STRONG_PW, "new_password": NEW_STRONG_PW})
        self.assertEqual(code, 200)

        # Logout revokes session
        code, _ = self._request("POST", "/api/auth/logout")
        self.assertEqual(code, 200)
        code, _ = self._request("GET", "/api/members")
        self.assertEqual(code, 401)

        # Old password rejected, new password succeeds
        code, _ = self._request("POST", "/api/auth/login", {"username": "admin_user", "password": STRONG_PW})
        self.assertEqual(code, 401)
        code, login_ok = self._request("POST", "/api/auth/login", {"username": "admin_user", "password": NEW_STRONG_PW})
        self.assertEqual(code, 200)
        self.assertTrue(login_ok["authenticated"])

        code, dash = self._request("GET", "/api/dashboard")
        self.assertEqual(code, 200)
        self.assertEqual(dash["collected_fines"], 2000.0)


if __name__ == "__main__":
    unittest.main()
