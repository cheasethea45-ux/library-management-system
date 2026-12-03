"""Automated unit and HTTP API integration tests for the Library Management System."""

from __future__ import annotations

import json
import os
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

from db import ConflictError, LibraryDB, NotFoundError, ValidationError  # noqa: E402
from server import create_server  # noqa: E402


class LibraryDBTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test_library.db")
        self.db = LibraryDB(self.db_path)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_book_management_crud_search_and_stock(self) -> None:
        # 1. Add new book
        b1 = self.db.create_book({"code": "BK-100", "title": "ប្រវត្តិសាស្ត្រខ្មែរ", "author": "ត្រឹង ងា", "total_copies": 3})
        b2 = self.db.create_book({"code": "BK-200", "title": "Clean Architecture", "author": "Robert Martin", "total_copies": 2})
        self.assertEqual(b1["available_copies"], 3)

        # Duplicate code blocked
        with self.assertRaises(ConflictError):
            self.db.create_book({"code": "bk-100", "title": "Duplicate"})

        # 2. Edit book info & stock
        updated = self.db.update_book(b1["id"], {"title": "ប្រវត្តិសាស្ត្រខ្មែរ (កែសម្រួល)", "total_copies": 5})
        self.assertEqual(updated["title"], "ប្រវត្តិសាស្ត្រខ្មែរ (កែសម្រួល)")
        self.assertEqual(updated["total_copies"], 5)
        self.assertEqual(updated["available_copies"], 5)

        # Adjust stock +/-
        adjusted = self.db.adjust_book_stock(b1["id"], -2)
        self.assertEqual(adjusted["total_copies"], 3)
        self.assertEqual(adjusted["available_copies"], 3)

        # 3. Search by title or code
        by_title = self.db.list_books("Clean")
        self.assertEqual(len(by_title), 1)
        self.assertEqual(by_title[0]["code"], "BK-200")

        by_code = self.db.list_books("BK-100")
        self.assertEqual(len(by_code), 1)
        self.assertEqual(by_code[0]["id"], b1["id"])

        # 4. Delete book
        self.db.delete_book(b2["id"])
        with self.assertRaises(NotFoundError):
            self.db.get_book(b2["id"])

    def test_member_management_crud_search_and_history(self) -> None:
        # Register new member (auto-generated code)
        m1 = self.db.create_member({"full_name": "សុខ ដារ៉ា", "phone": "012345678"})
        self.assertEqual(m1["member_code"], "MB-001")

        # Register with explicit code
        m2 = self.db.create_member({"member_code": "MB-999", "full_name": "Chanthy", "phone": "077111222"})

        # Edit member
        m1_upd = self.db.update_member(m1["id"], {"full_name": "សុខ ដារ៉ាវុធ", "phone": "012999888"})
        self.assertEqual(m1_upd["phone"], "012999888")

        # Search member
        found = self.db.list_members("ដារ៉ាវុធ")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["id"], m1["id"])

        # Delete unused member
        self.db.delete_member(m2["id"])
        with self.assertRaises(NotFoundError):
            self.db.get_member(m2["id"])

    def test_borrow_return_overdue_and_late_fines(self) -> None:
        self.db.update_settings({"fine_per_day": 1500, "currency": "KHR", "default_loan_days": 10})
        book = self.db.create_book({"code": "BK-500", "title": "Python Mastery", "total_copies": 2})
        member = self.db.create_member({"full_name": "Nary", "phone": "098765432"})

        # Borrow 1 copy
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

        # Cannot reduce total stock below borrowed copies
        with self.assertRaises(ConflictError):
            self.db.update_book(book["id"], {"total_copies": 0})

        # Cannot delete book or member while loan is active
        with self.assertRaises(ConflictError):
            self.db.delete_book(book["id"])
        with self.assertRaises(ConflictError):
            self.db.delete_member(member["id"])

        # Track unreturned & overdue as of 2026-11-15 (4 days late)
        active = self.db.list_loans(filter_mode="active", as_of=date(2026, 11, 15))
        self.assertEqual(len(active), 1)
        overdue = self.db.list_loans(filter_mode="overdue", as_of=date(2026, 11, 15))
        self.assertEqual(len(overdue), 1)
        self.assertEqual(overdue[0]["current_late_days"], 4)
        self.assertEqual(overdue[0]["estimated_fine"], 6000.0)

        # Due date before borrow date rejected
        with self.assertRaises(ValidationError):
            self.db.create_loan(
                {
                    "book_id": book["id"],
                    "member_id": member["id"],
                    "borrow_date": "2026-11-10",
                    "due_date": "2026-11-05",
                }
            )

        # Return 4 days late without paying fine immediately
        returned = self.db.return_loan(
            loan["id"],
            {"return_date": "2026-11-15", "mark_fine_paid": False},
        )
        self.assertEqual(returned["status"], "returned")
        self.assertEqual(returned["late_days"], 4)
        self.assertEqual(returned["fine_amount"], 6000.0)
        self.assertEqual(returned["fine_paid"], 0)
        self.assertEqual(self.db.get_book(book["id"])["available_copies"], 2)

        # Member cannot be deleted while fine is unpaid
        with self.assertRaises(ConflictError):
            self.db.delete_member(member["id"])

        # Pay fine
        paid = self.db.pay_loan_fine(loan["id"], {"paid_date": "2026-11-15"})
        self.assertEqual(paid["fine_paid"], 1)

        # Check member borrow & return history
        history = self.db.get_member_history(member["id"])
        self.assertEqual(len(history["loans"]), 1)
        self.assertEqual(history["loans"][0]["fine_amount"], 6000.0)

        # Now deleting member succeeds and preserves loan snapshot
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

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.tmpdir.cleanup()

    def _request(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
        url = f"http://127.0.0.1:{self.port}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        if body is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read().decode("utf-8"))

    def test_end_to_end_http_workflow(self) -> None:
        # Static homepage serves HTML
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/", timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            html = resp.read().decode("utf-8")
            self.assertIn("ប្រព័ន្ធគ្រប់គ្រងបណ្ណាល័យ", html)

        # Create book via API
        code, book = self._request("POST", "/api/books", {"code": "BK-01", "title": "Khmer Poetry", "total_copies": 1})
        self.assertEqual(code, 201)

        # Create member via API
        code, member = self._request("POST", "/api/members", {"full_name": "Dara", "phone": "010203040"})
        self.assertEqual(code, 201)

        # Borrow book
        code, loan = self._request(
            "POST",
            "/api/loans",
            {"book_id": book["id"], "member_id": member["id"], "borrow_date": "2026-11-01", "due_date": "2026-11-05"},
        )
        self.assertEqual(code, 201)

        # Second borrow fails with 409 because stock is 0
        code, err = self._request(
            "POST",
            "/api/loans",
            {"book_id": book["id"], "member_id": member["id"], "borrow_date": "2026-11-02", "due_date": "2026-11-06"},
        )
        self.assertEqual(code, 409)
        self.assertIn("Not enough stock", err["error"])

        # Return book 2 days late -> 2000 KHR fine
        code, ret = self._request("POST", f"/api/loans/{loan['id']}/return", {"return_date": "2026-11-07", "mark_fine_paid": False})
        self.assertEqual(code, 200)
        self.assertEqual(ret["late_days"], 2)
        self.assertEqual(ret["fine_amount"], 2000.0)

        # Pay fine
        code, paid = self._request("POST", f"/api/loans/{loan['id']}/pay-fine", {"paid_date": "2026-11-07"})
        self.assertEqual(code, 200)
        self.assertEqual(paid["fine_paid"], 1)

        # Dashboard reflects updated counts
        code, dash = self._request("GET", "/api/dashboard")
        self.assertEqual(code, 200)
        self.assertEqual(dash["total_titles"], 1)
        self.assertEqual(dash["active_loans"], 0)
        self.assertEqual(dash["collected_fines"], 2000.0)


if __name__ == "__main__":
    unittest.main()
