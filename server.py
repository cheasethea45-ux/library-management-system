"""HTTP server and REST API for the Library Management System."""

from __future__ import annotations

import json
import mimetypes
import os
import re
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from db import LibraryDB, LibraryError, NotFoundError, ValidationError

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")


class LibraryRequestHandler(BaseHTTPRequestHandler):
    """REST API and static asset handler."""

    server_version = "KhmerLibraryHTTP/1.0"

    @property
    def db(self) -> LibraryDB:
        return self.server.db  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:
        if getattr(self.server, "quiet", False):
            return
        super().log_message(format, *args)

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any]:
        length_header = self.headers.get("Content-Length", "0")
        try:
            length = int(length_header)
        except ValueError as exc:
            raise ValidationError("Invalid Content-Length header.") from exc
        if length == 0:
            return {}
        if length > 2 * 1024 * 1024:
            raise ValidationError("Request payload too large.")
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValidationError("Invalid JSON request body.") from exc
        if not isinstance(data, dict):
            raise ValidationError("JSON body must be an object.")
        return data

    def _serve_static(self, rel_path: str) -> None:
        clean_rel = "index.html" if rel_path in ("", "/") else rel_path.lstrip("/")
        candidate = os.path.realpath(os.path.join(STATIC_DIR, clean_rel))
        static_root = os.path.realpath(STATIC_DIR)
        if not (candidate == static_root or candidate.startswith(static_root + os.sep)):
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Access denied."})
            return
        if not os.path.isfile(candidate):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "File not found."})
            return

        mime_type, _ = mimetypes.guess_type(candidate)
        if candidate.endswith(".js"):
            mime_type = "application/javascript; charset=utf-8"
        elif candidate.endswith(".css"):
            mime_type = "text/css; charset=utf-8"
        elif candidate.endswith(".html"):
            mime_type = "text/html; charset=utf-8"
        else:
            mime_type = mime_type or "application/octet-stream"

        with open(candidate, "rb") as f:
            content = f.read()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", mime_type)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def _dispatch(self, method: str) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if not path.startswith("/api/"):
            if method == "GET":
                self._serve_static(path)
                return
            self._send_json(HTTPStatus.METHOD_NOT_ALLOWED, {"error": "Method not allowed."})
            return

        try:
            if method == "GET" and path == "/api/dashboard":
                self._send_json(HTTPStatus.OK, self.db.get_dashboard_summary())
                return

            if path == "/api/settings":
                if method == "GET":
                    self._send_json(HTTPStatus.OK, self.db.get_settings())
                    return
                if method == "PUT":
                    self._send_json(HTTPStatus.OK, self.db.update_settings(self._read_json_body()))
                    return

            # Books
            if path == "/api/books":
                if method == "GET":
                    q = qs.get("q", [""])[0]
                    self._send_json(HTTPStatus.OK, {"books": self.db.list_books(q)})
                    return
                if method == "POST":
                    created = self.db.create_book(self._read_json_body())
                    self._send_json(HTTPStatus.CREATED, created)
                    return

            m = re.fullmatch(r"/api/books/(\d+)", path)
            if m:
                book_id = int(m.group(1))
                if method == "GET":
                    self._send_json(HTTPStatus.OK, self.db.get_book(book_id))
                    return
                if method == "PUT":
                    self._send_json(HTTPStatus.OK, self.db.update_book(book_id, self._read_json_body()))
                    return
                if method == "DELETE":
                    self.db.delete_book(book_id)
                    self._send_json(HTTPStatus.OK, {"deleted": True})
                    return

            m = re.fullmatch(r"/api/books/(\d+)/stock", path)
            if m and method == "POST":
                book_id = int(m.group(1))
                body = self._read_json_body()
                updated = self.db.adjust_book_stock(book_id, body.get("delta"))
                self._send_json(HTTPStatus.OK, updated)
                return

            # Members
            if path == "/api/members":
                if method == "GET":
                    q = qs.get("q", [""])[0]
                    self._send_json(HTTPStatus.OK, {"members": self.db.list_members(q)})
                    return
                if method == "POST":
                    created = self.db.create_member(self._read_json_body())
                    self._send_json(HTTPStatus.CREATED, created)
                    return

            m = re.fullmatch(r"/api/members/(\d+)", path)
            if m:
                member_id = int(m.group(1))
                if method == "GET":
                    self._send_json(HTTPStatus.OK, self.db.get_member(member_id))
                    return
                if method == "PUT":
                    self._send_json(HTTPStatus.OK, self.db.update_member(member_id, self._read_json_body()))
                    return
                if method == "DELETE":
                    self.db.delete_member(member_id)
                    self._send_json(HTTPStatus.OK, {"deleted": True})
                    return

            m = re.fullmatch(r"/api/members/(\d+)/history", path)
            if m and method == "GET":
                member_id = int(m.group(1))
                self._send_json(HTTPStatus.OK, self.db.get_member_history(member_id))
                return

            # Loans (Borrow & Return)
            if path == "/api/loans":
                if method == "GET":
                    filter_mode = qs.get("filter", ["all"])[0]
                    q = qs.get("q", [""])[0]
                    self._send_json(HTTPStatus.OK, {"loans": self.db.list_loans(filter_mode=filter_mode, query=q)})
                    return
                if method == "POST":
                    created = self.db.create_loan(self._read_json_body())
                    self._send_json(HTTPStatus.CREATED, created)
                    return

            m = re.fullmatch(r"/api/loans/(\d+)/return", path)
            if m and method == "POST":
                loan_id = int(m.group(1))
                updated = self.db.return_loan(loan_id, self._read_json_body())
                self._send_json(HTTPStatus.OK, updated)
                return

            m = re.fullmatch(r"/api/loans/(\d+)/pay-fine", path)
            if m and method == "POST":
                loan_id = int(m.group(1))
                updated = self.db.pay_loan_fine(loan_id, self._read_json_body())
                self._send_json(HTTPStatus.OK, updated)
                return

            raise NotFoundError(f"Endpoint '{path}' not found.")
        except LibraryError as exc:
            self._send_json(exc.status_code, {"error": str(exc)})
        except Exception as exc:  # pragma: no cover - defensive fallback
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Internal error: {exc}"})

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_PUT(self) -> None:
        self._dispatch("PUT")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")


def create_server(
    db: LibraryDB,
    host: str = "127.0.0.1",
    port: int = 8080,
    quiet: bool = False,
) -> ThreadingHTTPServer:
    """Create and return a configured ThreadingHTTPServer bound to db."""
    server = ThreadingHTTPServer((host, port), LibraryRequestHandler)
    server.db = db  # type: ignore[attr-defined]
    server.quiet = quiet  # type: ignore[attr-defined]
    return server


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    host = os.environ.get("HOST", "127.0.0.1")
    db_path = os.environ.get("LIBRARY_DB_PATH") or os.path.join(BASE_DIR, "library.db")
    db = LibraryDB(db_path=db_path)
    db.seed_sample_data()
    server = create_server(db=db, host=host, port=port)
    print(f"Library Management System running at http://{host}:{server.server_address[1]}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
