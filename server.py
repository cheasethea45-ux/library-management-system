"""HTTP server and REST API for the Library Management System."""

from __future__ import annotations

import json
import mimetypes
import os
import re
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from db import LibraryDB, LibraryError, NotFoundError, UnauthorizedError, ValidationError

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")
SESSION_COOKIE_NAME = "lib_session"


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

    def _send_json(
        self,
        status: int,
        payload: Any,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if extra_headers:
            for key, val in extra_headers:
                self.send_header(key, val)
        self.end_headers()
        self.wfile.write(body)

    def _get_session_token(self) -> str | None:
        raw_cookie = self.headers.get("Cookie", "")
        if not raw_cookie:
            return None
        cookie = SimpleCookie()
        try:
            cookie.load(raw_cookie)
        except Exception:
            return None
        morsel = cookie.get(SESSION_COOKIE_NAME)
        return morsel.value if morsel and morsel.value else None

    def _session_cookie_header(self, token: str, clear: bool = False) -> tuple[str, str]:
        parts = [f"{SESSION_COOKIE_NAME}={'' if clear else token}", "HttpOnly", "Path=/", "SameSite=Lax"]
        if clear:
            parts.append("Max-Age=0")
        proto = self.headers.get("X-Forwarded-Proto", "").lower()
        if proto == "https" or os.environ.get("COOKIE_SECURE") == "1":
            parts.append("Secure")
        return ("Set-Cookie", "; ".join(parts))

    def _require_admin(self) -> dict[str, Any]:
        return self.db.validate_session(self._get_session_token())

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
            # Authentication & Session endpoints (public entrypoints)
            if path == "/api/auth/status" and method == "GET":
                needs_setup = not self.db.has_admin()
                token = self._get_session_token()
                if not token or needs_setup:
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "needs_setup": needs_setup,
                            "authenticated": False,
                            "admin": None,
                            "expired": False,
                        },
                    )
                    return
                try:
                    admin = self.db.validate_session(token)
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "needs_setup": False,
                            "authenticated": True,
                            "admin": admin,
                            "expired": False,
                        },
                    )
                except UnauthorizedError as exc:
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "needs_setup": False,
                            "authenticated": False,
                            "admin": None,
                            "expired": exc.error_code == "SESSION_EXPIRED",
                        },
                        extra_headers=[self._session_cookie_header("", clear=True)],
                    )
                return

            if path == "/api/auth/setup" and method == "POST":
                body = self._read_json_body()
                username = body.get("username", "")
                password = body.get("password", "")
                full_name = body.get("full_name", "")
                self.db.setup_initial_admin(username=username, password=password, full_name=full_name)
                token, admin = self.db.authenticate_admin(username, password)
                self._send_json(
                    HTTPStatus.CREATED,
                    {"authenticated": True, "admin": admin},
                    extra_headers=[self._session_cookie_header(token)],
                )
                return

            if path == "/api/auth/login" and method == "POST":
                body = self._read_json_body()
                token, admin = self.db.authenticate_admin(body.get("username"), body.get("password"))
                self._send_json(
                    HTTPStatus.OK,
                    {"authenticated": True, "admin": admin},
                    extra_headers=[self._session_cookie_header(token)],
                )
                return

            if path == "/api/auth/logout" and method == "POST":
                self.db.revoke_session(self._get_session_token())
                self._send_json(
                    HTTPStatus.OK,
                    {"authenticated": False},
                    extra_headers=[self._session_cookie_header("", clear=True)],
                )
                return

            if path == "/api/public/books" and method == "GET":
                q = qs.get("q", [""])[0]
                self._send_json(HTTPStatus.OK, {"books": self.db.list_public_books(q)})
                return

            # All routes below require an active, non-expired administrator session
            admin = self._require_admin()

            if path == "/api/auth/password" and method == "PUT":
                body = self._read_json_body()
                self.db.change_admin_password(
                    admin_id=admin["id"],
                    current_password=str(body.get("current_password", "")),
                    new_password=str(body.get("new_password", "")),
                    keep_raw_token=self._get_session_token(),
                )
                self._send_json(HTTPStatus.OK, {"updated": True})
                return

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
            headers = (
                [self._session_cookie_header("", clear=True)]
                if isinstance(exc, UnauthorizedError) and exc.error_code == "SESSION_EXPIRED"
                else None
            )
            self._send_json(exc.status_code, {"error": str(exc), "code": exc.error_code}, extra_headers=headers)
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
    db.ensure_admin_from_env()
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
