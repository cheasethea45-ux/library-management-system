"""SQLite database layer for the Library Management System."""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from datetime import date, datetime, timedelta
from typing import Any, Iterator

DEFAULT_DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "library.db")


class LibraryError(Exception):
    """Base domain error for library operations."""

    status_code = 400


class ValidationError(LibraryError):
    """Raised when input data fails validation."""

    status_code = 400


class NotFoundError(LibraryError):
    """Raised when a requested entity does not exist."""

    status_code = 404


class ConflictError(LibraryError):
    """Raised when an operation violates state or uniqueness constraints."""

    status_code = 409


def _parse_iso_date(value: str, field_name: str) -> date:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field_name} is required (YYYY-MM-DD).")
    try:
        return datetime.strptime(value.strip(), "%Y-%m-%d").date()
    except ValueError as exc:
        raise ValidationError(f"{field_name} must be in YYYY-MM-DD format.") from exc


def _require_non_empty(value: Any, field_name: str) -> str:
    text = str(value).strip() if value is not None else ""
    if not text:
        raise ValidationError(f"{field_name} is required.")
    return text


def _parse_int(value: Any, field_name: str, minimum: int = 0) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise ValidationError(f"{field_name} must be an integer.") from exc
    if parsed < minimum:
        raise ValidationError(f"{field_name} must be at least {minimum}.")
    return parsed


def _parse_float(value: Any, field_name: str, minimum: float = 0.0) -> float:
    try:
        parsed = float(value)
    except (TypeError, ValueError) as exc:
        raise ValidationError(f"{field_name} must be a number.") from exc
    if parsed < minimum:
        raise ValidationError(f"{field_name} must be at least {minimum}.")
    return parsed


class LibraryDB:
    """Thread-safe SQLite data access object for books, members, loans, and settings."""

    def __init__(self, db_path: str = DEFAULT_DB_PATH) -> None:
        self.db_path = db_path
        self.init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS settings (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    fine_per_day REAL NOT NULL DEFAULT 1000,
                    currency TEXT NOT NULL DEFAULT 'KHR',
                    default_loan_days INTEGER NOT NULL DEFAULT 14
                );

                CREATE TABLE IF NOT EXISTS books (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    code TEXT NOT NULL UNIQUE,
                    title TEXT NOT NULL,
                    author TEXT NOT NULL DEFAULT '',
                    category TEXT NOT NULL DEFAULT '',
                    publisher TEXT NOT NULL DEFAULT '',
                    publish_year INTEGER,
                    total_copies INTEGER NOT NULL DEFAULT 1 CHECK (total_copies >= 0),
                    available_copies INTEGER NOT NULL DEFAULT 1 CHECK (available_copies >= 0),
                    shelf_location TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS members (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    member_code TEXT NOT NULL UNIQUE,
                    full_name TEXT NOT NULL,
                    phone TEXT NOT NULL DEFAULT '',
                    email TEXT NOT NULL DEFAULT '',
                    address TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
                    joined_at TEXT NOT NULL DEFAULT (date('now')),
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS loans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    book_id INTEGER REFERENCES books(id) ON DELETE SET NULL,
                    member_id INTEGER REFERENCES members(id) ON DELETE SET NULL,
                    book_code_snapshot TEXT NOT NULL,
                    book_title_snapshot TEXT NOT NULL,
                    member_code_snapshot TEXT NOT NULL,
                    member_name_snapshot TEXT NOT NULL,
                    quantity INTEGER NOT NULL DEFAULT 1 CHECK (quantity >= 1),
                    borrow_date TEXT NOT NULL,
                    due_date TEXT NOT NULL,
                    return_date TEXT,
                    status TEXT NOT NULL DEFAULT 'borrowed' CHECK (status IN ('borrowed', 'returned')),
                    late_days INTEGER NOT NULL DEFAULT 0,
                    fine_amount REAL NOT NULL DEFAULT 0,
                    fine_paid INTEGER NOT NULL DEFAULT 1 CHECK (fine_paid IN (0, 1)),
                    fine_paid_at TEXT,
                    notes TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                """
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO settings (id, fine_per_day, currency, default_loan_days)
                VALUES (1, 1000, 'KHR', 14);
                """
            )

    def seed_sample_data(self) -> None:
        """Populate starter Khmer & English books, members, and loans if DB is empty."""
        with self._connect() as conn:
            book_count = conn.execute("SELECT COUNT(*) FROM books").fetchone()[0]
            member_count = conn.execute("SELECT COUNT(*) FROM members").fetchone()[0]
            if book_count > 0 or member_count > 0:
                return

            today = date.today()
            sample_books = [
                ("BK-001", "ប្រវត្តិសាស្ត្រខ្មែរ (History of Cambodia)", "ត្រឹង ងា", "ប្រវត្តិសាស្ត្រ / History", "បណ្ណាគារអង្គរ", 2015, 5, 4, "A-01"),
                ("BK-002", "គុណធម៌ និងភាពជាអ្នកដឹកនាំ", "សុខ សំណាង", "អភិវឌ្ឍខ្លួន / Self-Help", "ភ្នំពេញបោះពុម្ព", 2021, 4, 3, "B-03"),
                ("BK-003", "Clean Code", "Robert C. Martin", "បច្ចេកវិទ្យា / Technology", "Prentice Hall", 2008, 3, 2, "C-12"),
                ("BK-004", "ភាសា Python សម្រាប់អ្នកចាប់ផ្តើម", "ចាន់ ដារ៉ា", "បច្ចេកវិទ្យា / Technology", "វិទ្យាស្ថានបច្ចេកវិទ្យា", 2023, 6, 6, "C-15"),
                ("BK-005", "ផ្កាស្រពោន (Phka Sropoun)", "នូ ហាច", "អក្សរសិល្ប៍ / Literature", "អក្សរសិល្ប៍ខ្មែរ", 1949, 4, 4, "A-08"),
            ]
            conn.executemany(
                """
                INSERT INTO books (code, title, author, category, publisher, publish_year, total_copies, available_copies, shelf_location)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                sample_books,
            )

            sample_members = [
                ("MB-001", "សុខ វិបុល (Sok Vibol)", "012 345 678", "vibol@example.com", "ភ្នំពេញ", "active", (today - timedelta(days=90)).isoformat()),
                ("MB-002", "ចាន់ ស្រីនាង (Chan Sreyneang)", "077 889 900", "sreyneang@example.com", "សៀមរាប", "active", (today - timedelta(days=60)).isoformat()),
                ("MB-003", "លី ភារម្យ (Ly Phearom)", "098 112 233", "phearom@example.com", "បាត់ដំបង", "active", (today - timedelta(days=30)).isoformat()),
            ]
            conn.executemany(
                """
                INSERT INTO members (member_code, full_name, phone, email, address, status, joined_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                sample_members,
            )

            # One active on-time loan, one active overdue loan, one returned loan with paid fine
            sample_loans = [
                (
                    1,
                    1,
                    "BK-001",
                    "ប្រវត្តិសាស្ត្រខ្មែរ (History of Cambodia)",
                    "MB-001",
                    "សុខ វិបុល (Sok Vibol)",
                    1,
                    (today - timedelta(days=4)).isoformat(),
                    (today + timedelta(days=10)).isoformat(),
                    None,
                    "borrowed",
                    0,
                    0,
                    1,
                    None,
                    "ការខ្ចីធម្មតា",
                ),
                (
                    2,
                    2,
                    "BK-002",
                    "គុណធម៌ និងភាពជាអ្នកដឹកនាំ",
                    "MB-002",
                    "ចាន់ ស្រីនាង (Chan Sreyneang)",
                    1,
                    (today - timedelta(days=19)).isoformat(),
                    (today - timedelta(days=5)).isoformat(),
                    None,
                    "borrowed",
                    0,
                    0,
                    1,
                    None,
                    "សៀវភៅយឺតកំណត់",
                ),
                (
                    3,
                    3,
                    "BK-003",
                    "Clean Code",
                    "MB-003",
                    "លី ភារម្យ (Ly Phearom)",
                    1,
                    (today - timedelta(days=20)).isoformat(),
                    (today - timedelta(days=6)).isoformat(),
                    None,
                    "borrowed",
                    0,
                    0,
                    1,
                    None,
                    "",
                ),
                (
                    5,
                    1,
                    "BK-005",
                    "ផ្កាស្រពោន (Phka Sropoun)",
                    "MB-001",
                    "សុខ វិបុល (Sok Vibol)",
                    1,
                    (today - timedelta(days=25)).isoformat(),
                    (today - timedelta(days=11)).isoformat(),
                    (today - timedelta(days=9)).isoformat(),
                    "returned",
                    2,
                    2000,
                    1,
                    (today - timedelta(days=9)).isoformat(),
                    "បានបង់ពិន័យរួចរាល់",
                ),
            ]
            conn.executemany(
                """
                INSERT INTO loans (
                    book_id, member_id, book_code_snapshot, book_title_snapshot,
                    member_code_snapshot, member_name_snapshot, quantity,
                    borrow_date, due_date, return_date, status,
                    late_days, fine_amount, fine_paid, fine_paid_at, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                sample_loans,
            )

    # ------------------------------------------------------------------
    # Settings
    # ------------------------------------------------------------------

    def get_settings(self) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute("SELECT fine_per_day, currency, default_loan_days FROM settings WHERE id = 1").fetchone()
            return dict(row)

    def update_settings(self, payload: dict[str, Any]) -> dict[str, Any]:
        current = self.get_settings()
        fine_per_day = _parse_float(
            payload.get("fine_per_day", current["fine_per_day"]),
            "fine_per_day",
            minimum=0.0,
        )
        default_loan_days = _parse_int(
            payload.get("default_loan_days", current["default_loan_days"]),
            "default_loan_days",
            minimum=1,
        )
        currency = str(payload.get("currency", current["currency"])).strip() or "KHR"
        with self._connect() as conn:
            conn.execute(
                "UPDATE settings SET fine_per_day = ?, currency = ?, default_loan_days = ? WHERE id = 1",
                (fine_per_day, currency, default_loan_days),
            )
        return self.get_settings()

    # ------------------------------------------------------------------
    # 1. Book Management
    # ------------------------------------------------------------------

    def list_books(self, query: str = "") -> list[dict[str, Any]]:
        q = query.strip()
        with self._connect() as conn:
            if q:
                like = f"%{q}%"
                rows = conn.execute(
                    """
                    SELECT *, (total_copies - available_copies) AS borrowed_copies
                    FROM books
                    WHERE title LIKE ? OR code LIKE ? OR author LIKE ? OR category LIKE ?
                    ORDER BY id DESC
                    """,
                    (like, like, like, like),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT *, (total_copies - available_copies) AS borrowed_copies
                    FROM books
                    ORDER BY id DESC
                    """
                ).fetchall()
            return [dict(r) for r in rows]

    def get_book(self, book_id: int) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT *, (total_copies - available_copies) AS borrowed_copies FROM books WHERE id = ?",
                (book_id,),
            ).fetchone()
            if not row:
                raise NotFoundError("Book not found.")
            return dict(row)

    def create_book(self, payload: dict[str, Any]) -> dict[str, Any]:
        code = _require_non_empty(payload.get("code"), "Book code")
        title = _require_non_empty(payload.get("title"), "Book title")
        author = str(payload.get("author", "")).strip()
        category = str(payload.get("category", "")).strip()
        publisher = str(payload.get("publisher", "")).strip()
        shelf_location = str(payload.get("shelf_location", "")).strip()
        publish_year = payload.get("publish_year")
        if publish_year in (None, ""):
            parsed_year = None
        else:
            parsed_year = _parse_int(publish_year, "publish_year", minimum=0)
        total_copies = _parse_int(payload.get("total_copies", 1), "total_copies", minimum=0)

        with self._connect() as conn:
            existing = conn.execute("SELECT id FROM books WHERE LOWER(code) = LOWER(?)", (code,)).fetchone()
            if existing:
                raise ConflictError(f"Book code '{code}' already exists.")
            cursor = conn.execute(
                """
                INSERT INTO books (code, title, author, category, publisher, publish_year, total_copies, available_copies, shelf_location)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (code, title, author, category, publisher, parsed_year, total_copies, total_copies, shelf_location),
            )
            book_id = cursor.lastrowid
        return self.get_book(book_id)

    def update_book(self, book_id: int, payload: dict[str, Any]) -> dict[str, Any]:
        current = self.get_book(book_id)
        code = _require_non_empty(payload.get("code", current["code"]), "Book code")
        title = _require_non_empty(payload.get("title", current["title"]), "Book title")
        author = str(payload.get("author", current["author"])).strip()
        category = str(payload.get("category", current["category"])).strip()
        publisher = str(payload.get("publisher", current["publisher"])).strip()
        shelf_location = str(payload.get("shelf_location", current["shelf_location"])).strip()

        raw_year = payload.get("publish_year", current["publish_year"])
        parsed_year = None if raw_year in (None, "") else _parse_int(raw_year, "publish_year", minimum=0)

        borrowed_copies = current["total_copies"] - current["available_copies"]
        new_total = _parse_int(payload.get("total_copies", current["total_copies"]), "total_copies", minimum=0)
        if new_total < borrowed_copies:
            raise ConflictError(
                f"Cannot reduce total stock to {new_total}; {borrowed_copies} copy(ies) are currently borrowed."
            )
        new_available = new_total - borrowed_copies

        with self._connect() as conn:
            dup = conn.execute(
                "SELECT id FROM books WHERE LOWER(code) = LOWER(?) AND id != ?",
                (code, book_id),
            ).fetchone()
            if dup:
                raise ConflictError(f"Book code '{code}' already exists.")
            conn.execute(
                """
                UPDATE books
                SET code = ?, title = ?, author = ?, category = ?, publisher = ?,
                    publish_year = ?, total_copies = ?, available_copies = ?,
                    shelf_location = ?, updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (
                    code,
                    title,
                    author,
                    category,
                    publisher,
                    parsed_year,
                    new_total,
                    new_available,
                    shelf_location,
                    book_id,
                ),
            )
        return self.get_book(book_id)

    def adjust_book_stock(self, book_id: int, delta: int) -> dict[str, Any]:
        if not isinstance(delta, int) or delta == 0:
            try:
                delta = int(delta)
            except (TypeError, ValueError) as exc:
                raise ValidationError("Stock adjustment delta must be a non-zero integer.") from exc
            if delta == 0:
                raise ValidationError("Stock adjustment delta must be non-zero.")

        current = self.get_book(book_id)
        return self.update_book(book_id, {"total_copies": current["total_copies"] + delta})

    def delete_book(self, book_id: int) -> None:
        self.get_book(book_id)
        with self._connect() as conn:
            active = conn.execute(
                "SELECT COUNT(*) FROM loans WHERE book_id = ? AND status = 'borrowed'",
                (book_id,),
            ).fetchone()[0]
            if active > 0:
                raise ConflictError("Cannot delete a book that currently has unreturned loans.")
            conn.execute("DELETE FROM books WHERE id = ?", (book_id,))

    # ------------------------------------------------------------------
    # 2. Member Management
    # ------------------------------------------------------------------

    def list_members(self, query: str = "") -> list[dict[str, Any]]:
        q = query.strip()
        with self._connect() as conn:
            sql_base = """
                SELECT m.*,
                       COALESCE(SUM(CASE WHEN l.status = 'borrowed' THEN l.quantity ELSE 0 END), 0) AS active_loans,
                       COALESCE(SUM(CASE WHEN l.status = 'returned' AND l.fine_paid = 0 THEN l.fine_amount ELSE 0 END), 0) AS unpaid_fines,
                       COUNT(l.id) AS total_loans
                FROM members m
                LEFT JOIN loans l ON l.member_id = m.id
            """
            if q:
                like = f"%{q}%"
                rows = conn.execute(
                    sql_base
                    + """
                    WHERE m.full_name LIKE ? OR m.member_code LIKE ? OR m.phone LIKE ? OR m.email LIKE ?
                    GROUP BY m.id
                    ORDER BY m.id DESC
                    """,
                    (like, like, like, like),
                ).fetchall()
            else:
                rows = conn.execute(
                    sql_base + " GROUP BY m.id ORDER BY m.id DESC"
                ).fetchall()
            return [dict(r) for r in rows]

    def get_member(self, member_id: int) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT m.*,
                       COALESCE(SUM(CASE WHEN l.status = 'borrowed' THEN l.quantity ELSE 0 END), 0) AS active_loans,
                       COALESCE(SUM(CASE WHEN l.status = 'returned' AND l.fine_paid = 0 THEN l.fine_amount ELSE 0 END), 0) AS unpaid_fines,
                       COUNT(l.id) AS total_loans
                FROM members m
                LEFT JOIN loans l ON l.member_id = m.id
                WHERE m.id = ?
                GROUP BY m.id
                """,
                (member_id,),
            ).fetchone()
            if not row:
                raise NotFoundError("Member not found.")
            return dict(row)

    def _generate_member_code(self, conn: sqlite3.Connection) -> str:
        row = conn.execute("SELECT COALESCE(MAX(id), 0) + 1 AS next_id FROM members").fetchone()
        candidate_num = int(row["next_id"])
        while True:
            candidate = f"MB-{candidate_num:03d}"
            exists = conn.execute("SELECT 1 FROM members WHERE LOWER(member_code) = LOWER(?)", (candidate,)).fetchone()
            if not exists:
                return candidate
            candidate_num += 1

    def create_member(self, payload: dict[str, Any]) -> dict[str, Any]:
        full_name = _require_non_empty(payload.get("full_name"), "Member full name")
        phone = str(payload.get("phone", "")).strip()
        email = str(payload.get("email", "")).strip()
        address = str(payload.get("address", "")).strip()
        status = str(payload.get("status", "active")).strip() or "active"
        if status not in ("active", "suspended"):
            raise ValidationError("Status must be 'active' or 'suspended'.")
        joined_at = payload.get("joined_at") or date.today().isoformat()
        _parse_iso_date(joined_at, "joined_at")

        with self._connect() as conn:
            raw_code = str(payload.get("member_code", "")).strip()
            member_code = raw_code if raw_code else self._generate_member_code(conn)
            dup = conn.execute(
                "SELECT id FROM members WHERE LOWER(member_code) = LOWER(?)",
                (member_code,),
            ).fetchone()
            if dup:
                raise ConflictError(f"Member code '{member_code}' already exists.")
            cursor = conn.execute(
                """
                INSERT INTO members (member_code, full_name, phone, email, address, status, joined_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (member_code, full_name, phone, email, address, status, joined_at),
            )
            member_id = cursor.lastrowid
        return self.get_member(member_id)

    def update_member(self, member_id: int, payload: dict[str, Any]) -> dict[str, Any]:
        current = self.get_member(member_id)
        member_code = _require_non_empty(payload.get("member_code", current["member_code"]), "Member code")
        full_name = _require_non_empty(payload.get("full_name", current["full_name"]), "Member full name")
        phone = str(payload.get("phone", current["phone"])).strip()
        email = str(payload.get("email", current["email"])).strip()
        address = str(payload.get("address", current["address"])).strip()
        status = str(payload.get("status", current["status"])).strip()
        if status not in ("active", "suspended"):
            raise ValidationError("Status must be 'active' or 'suspended'.")

        with self._connect() as conn:
            dup = conn.execute(
                "SELECT id FROM members WHERE LOWER(member_code) = LOWER(?) AND id != ?",
                (member_code, member_id),
            ).fetchone()
            if dup:
                raise ConflictError(f"Member code '{member_code}' already exists.")
            conn.execute(
                """
                UPDATE members
                SET member_code = ?, full_name = ?, phone = ?, email = ?,
                    address = ?, status = ?, updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (member_code, full_name, phone, email, address, status, member_id),
            )
        return self.get_member(member_id)

    def delete_member(self, member_id: int) -> None:
        member = self.get_member(member_id)
        if member["active_loans"] > 0:
            raise ConflictError("Cannot delete a member who still has unreturned books.")
        if member["unpaid_fines"] > 0:
            raise ConflictError("Cannot delete a member who has unpaid late fines.")
        with self._connect() as conn:
            conn.execute("DELETE FROM members WHERE id = ?", (member_id,))

    def get_member_history(self, member_id: int) -> dict[str, Any]:
        member = self.get_member(member_id)
        loans = self.list_loans(member_id=member_id)
        return {"member": member, "loans": loans}

    # ------------------------------------------------------------------
    # 3. Borrow & Return Management
    # ------------------------------------------------------------------

    def _enrich_loan(self, row: sqlite3.Row, fine_per_day: float, today: date) -> dict[str, Any]:
        item = dict(row)
        due = datetime.strptime(item["due_date"], "%Y-%m-%d").date()
        if item["status"] == "borrowed":
            overdue_days = max(0, (today - due).days)
            item["is_overdue"] = overdue_days > 0
            item["current_late_days"] = overdue_days
            item["estimated_fine"] = round(overdue_days * fine_per_day, 2)
        else:
            item["is_overdue"] = item["late_days"] > 0
            item["current_late_days"] = item["late_days"]
            item["estimated_fine"] = item["fine_amount"]
        return item

    def list_loans(
        self,
        filter_mode: str = "all",
        query: str = "",
        member_id: int | None = None,
        as_of: date | None = None,
    ) -> list[dict[str, Any]]:
        today = as_of or date.today()
        settings = self.get_settings()
        fine_per_day = float(settings["fine_per_day"])

        clauses = []
        params: list[Any] = []
        if member_id is not None:
            clauses.append("l.member_id = ?")
            params.append(member_id)
        if query.strip():
            like = f"%{query.strip()}%"
            clauses.append(
                "(l.book_title_snapshot LIKE ? OR l.book_code_snapshot LIKE ? "
                "OR l.member_name_snapshot LIKE ? OR l.member_code_snapshot LIKE ?)"
            )
            params.extend([like, like, like, like])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT l.*
                FROM loans l
                {where_sql}
                ORDER BY CASE WHEN l.status = 'borrowed' THEN 0 ELSE 1 END, l.due_date ASC, l.id DESC
                """,
                params,
            ).fetchall()

        enriched = [self._enrich_loan(row, fine_per_day, today) for row in rows]
        mode = filter_mode.strip().lower()
        if mode == "active":
            return [x for x in enriched if x["status"] == "borrowed"]
        if mode == "overdue":
            return [x for x in enriched if x["status"] == "borrowed" and x["is_overdue"]]
        if mode == "returned":
            return [x for x in enriched if x["status"] == "returned"]
        if mode == "fined":
            return [x for x in enriched if x["fine_amount"] > 0 and x["fine_paid"] == 0]
        return enriched

    def get_loan(self, loan_id: int, as_of: date | None = None) -> dict[str, Any]:
        today = as_of or date.today()
        settings = self.get_settings()
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM loans WHERE id = ?", (loan_id,)).fetchone()
            if not row:
                raise NotFoundError("Loan record not found.")
            return self._enrich_loan(row, float(settings["fine_per_day"]), today)

    def create_loan(self, payload: dict[str, Any]) -> dict[str, Any]:
        book_id = _parse_int(payload.get("book_id"), "book_id", minimum=1)
        member_id = _parse_int(payload.get("member_id"), "member_id", minimum=1)
        quantity = _parse_int(payload.get("quantity", 1), "quantity", minimum=1)

        settings = self.get_settings()
        borrow_str = payload.get("borrow_date") or date.today().isoformat()
        borrow_dt = _parse_iso_date(borrow_str, "borrow_date")
        due_str = payload.get("due_date") or (borrow_dt + timedelta(days=int(settings["default_loan_days"]))).isoformat()
        due_dt = _parse_iso_date(due_str, "due_date")
        if due_dt < borrow_dt:
            raise ValidationError("Due date cannot be earlier than borrow date.")
        notes = str(payload.get("notes", "")).strip()

        with self._connect() as conn:
            book = conn.execute("SELECT * FROM books WHERE id = ?", (book_id,)).fetchone()
            if not book:
                raise NotFoundError("Selected book does not exist.")
            member = conn.execute("SELECT * FROM members WHERE id = ?", (member_id,)).fetchone()
            if not member:
                raise NotFoundError("Selected member does not exist.")
            if member["status"] != "active":
                raise ConflictError("Member is currently suspended and cannot borrow books.")
            if book["available_copies"] < quantity:
                raise ConflictError(
                    f"Not enough stock for '{book['title']}' (available: {book['available_copies']}, requested: {quantity})."
                )

            conn.execute(
                "UPDATE books SET available_copies = available_copies - ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                (quantity, book_id),
            )
            cursor = conn.execute(
                """
                INSERT INTO loans (
                    book_id, member_id, book_code_snapshot, book_title_snapshot,
                    member_code_snapshot, member_name_snapshot, quantity,
                    borrow_date, due_date, status, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'borrowed', ?)
                """,
                (
                    book_id,
                    member_id,
                    book["code"],
                    book["title"],
                    member["member_code"],
                    member["full_name"],
                    quantity,
                    borrow_dt.isoformat(),
                    due_dt.isoformat(),
                    notes,
                ),
            )
            loan_id = cursor.lastrowid
        return self.get_loan(loan_id)

    def return_loan(self, loan_id: int, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        payload = payload or {}
        settings = self.get_settings()
        fine_per_day = float(settings["fine_per_day"])

        return_str = payload.get("return_date") or date.today().isoformat()
        return_dt = _parse_iso_date(return_str, "return_date")

        with self._connect() as conn:
            loan = conn.execute("SELECT * FROM loans WHERE id = ?", (loan_id,)).fetchone()
            if not loan:
                raise NotFoundError("Loan record not found.")
            if loan["status"] == "returned":
                raise ConflictError("This book has already been returned.")

            borrow_dt = datetime.strptime(loan["borrow_date"], "%Y-%m-%d").date()
            if return_dt < borrow_dt:
                raise ValidationError("Return date cannot be earlier than borrow date.")

            due_dt = datetime.strptime(loan["due_date"], "%Y-%m-%d").date()
            late_days = max(0, (return_dt - due_dt).days)

            if payload.get("fine_amount") is not None and payload.get("fine_amount") != "":
                fine_amount = _parse_float(payload.get("fine_amount"), "fine_amount", minimum=0.0)
            else:
                fine_amount = round(late_days * fine_per_day * int(loan["quantity"]), 2)

            if fine_amount == 0:
                fine_paid = 1
                fine_paid_at = return_dt.isoformat()
            else:
                mark_paid = bool(payload.get("mark_fine_paid", False))
                fine_paid = 1 if mark_paid else 0
                fine_paid_at = return_dt.isoformat() if mark_paid else None

            notes = str(payload.get("notes", loan["notes"])).strip()

            conn.execute(
                """
                UPDATE loans
                SET return_date = ?, status = 'returned', late_days = ?,
                    fine_amount = ?, fine_paid = ?, fine_paid_at = ?, notes = ?
                WHERE id = ?
                """,
                (return_dt.isoformat(), late_days, fine_amount, fine_paid, fine_paid_at, notes, loan_id),
            )
            if loan["book_id"] is not None:
                conn.execute(
                    """
                    UPDATE books
                    SET available_copies = MIN(total_copies, available_copies + ?),
                        updated_at = CURRENT_TIMESTAMP
                    WHERE id = ?
                    """,
                    (loan["quantity"], loan["book_id"]),
                )

        return self.get_loan(loan_id)

    def pay_loan_fine(self, loan_id: int, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        payload = payload or {}
        paid_date = payload.get("paid_date") or date.today().isoformat()
        _parse_iso_date(paid_date, "paid_date")

        with self._connect() as conn:
            loan = conn.execute("SELECT * FROM loans WHERE id = ?", (loan_id,)).fetchone()
            if not loan:
                raise NotFoundError("Loan record not found.")
            if loan["status"] != "returned":
                raise ConflictError("Return the book first before settling the fine.")
            if loan["fine_amount"] <= 0:
                raise ConflictError("This loan has no fine to pay.")
            if loan["fine_paid"] == 1:
                raise ConflictError("This fine has already been paid.")

            waive = bool(payload.get("waive", False))
            new_amount = 0.0 if waive else float(loan["fine_amount"])
            conn.execute(
                "UPDATE loans SET fine_amount = ?, fine_paid = 1, fine_paid_at = ? WHERE id = ?",
                (new_amount, paid_date, loan_id),
            )
        return self.get_loan(loan_id)

    # ------------------------------------------------------------------
    # Dashboard summary
    # ------------------------------------------------------------------

    def get_dashboard_summary(self, as_of: date | None = None) -> dict[str, Any]:
        today = (as_of or date.today()).isoformat()
        with self._connect() as conn:
            book_stats = conn.execute(
                """
                SELECT COUNT(*) AS total_titles,
                       COALESCE(SUM(total_copies), 0) AS total_copies,
                       COALESCE(SUM(available_copies), 0) AS available_copies
                FROM books
                """
            ).fetchone()
            member_stats = conn.execute(
                """
                SELECT COUNT(*) AS total_members,
                       COALESCE(SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END), 0) AS active_members
                FROM members
                """
            ).fetchone()
            loan_stats = conn.execute(
                """
                SELECT COALESCE(SUM(CASE WHEN status = 'borrowed' THEN 1 ELSE 0 END), 0) AS active_loans,
                       COALESCE(SUM(CASE WHEN status = 'borrowed' THEN quantity ELSE 0 END), 0) AS borrowed_copies,
                       COALESCE(SUM(CASE WHEN status = 'borrowed' AND due_date < ? THEN 1 ELSE 0 END), 0) AS overdue_loans,
                       COALESCE(SUM(CASE WHEN status = 'returned' AND fine_paid = 0 THEN fine_amount ELSE 0 END), 0) AS unpaid_fines,
                       COALESCE(SUM(CASE WHEN status = 'returned' AND fine_paid = 1 THEN fine_amount ELSE 0 END), 0) AS collected_fines
                FROM loans
                """,
                (today,),
            ).fetchone()

        return {
            **dict(book_stats),
            **dict(member_stats),
            **dict(loan_stats),
            "settings": self.get_settings(),
        }
