# ប្រព័ន្ធគ្រប់គ្រងបណ្ណាល័យ | Library Management System

A bilingual (Khmer `ខ្មែរ` / English `EN`) Library Management System built with Python 3, SQLite, and a responsive web interface.

## Features

1. **មុខងារគ្រប់គ្រងសៀវភៅ (Book Management)**
   - Add, edit, and delete books
   - Search by title, book code, author, or category
   - Manage total & available stock (`+` / `−` quick controls and validation against borrowed copies)

2. **មុខងារគ្រប់គ្រងសមាជិក (Member Management)**
   - Register, edit, and delete members
   - Search by name, member code, phone, or email
   - View complete borrow & return history per member

3. **មុខងារគ្រប់គ្រងការខ្ចី និងប្រគល់សៀវភៅ (Borrow & Return Management)**
   - Record borrowing with customizable borrow date and due date
   - Record returns and restore stock automatically
   - Track unreturned and overdue books
   - Calculate, collect, or waive late return fines (configurable daily rate)

---

## Security & Access Control

- **Protected Admin Login**: Administrator authentication uses salted `scrypt` password hashing (`hashlib.scrypt` + `hmac.compare_digest`), never plaintext passwords.
- **Strong Password Policy**: Enforces at least 12 characters with uppercase, lowercase, digit, and special character.
- **Auto-Expiring Inactive Sessions**: Server-side `HttpOnly` session cookies automatically expire after inactivity (default 15 minutes, configurable in Settings or via `SESSION_IDLE_TIMEOUT_SECONDS`).
- **Member Privacy**: Unauthenticated visitors can only browse the read-only public book catalog (`/api/public/books`); viewing member details, phone numbers, emails, borrowing history, or modifying members requires an active administrator session.

## Run Locally

Requirements: **Python 3.10+** (no external packages needed).

```bash
python3 server.py
```

Open: `http://127.0.0.1:8080`

To allow devices on the same Wi-Fi/LAN to connect:

```bash
HOST=0.0.0.0 PORT=8080 python3 server.py
```

## Run Tests

```bash
python3 -m unittest discover -s tests -v
```

---

## Deploy to Render (Free Public URL)

1. Push this folder to a **GitHub** repository:
   ```bash
   git init
   git add .
   git commit -m "Initial library management system"
   git branch -M main
   git remote add origin https://github.com/<your-username>/<your-repo>.git
   git push -u origin main
   ```
2. Go to [Render](https://render.com) → **New +** → **Web Service** (or **Blueprint** to use `render.yaml` automatically).
3. Connect your GitHub repository and verify settings:
   - **Runtime**: `Python 3`
   - **Build Command**: `python3 -m unittest discover -s tests -v`
   - **Start Command**: `HOST=0.0.0.0 python3 server.py`
4. Click **Create Web Service**. Once deployed, Render gives you a public URL (e.g. `https://library-management-system.onrender.com`) you can send directly to your teacher.

> **Note on Render Free Tier**: Free instances spin down after inactivity and use ephemeral local storage, so `library.db` resets to the built-in sample data after a redeploy or restart unless a persistent disk is attached (`LIBRARY_DB_PATH=/var/data/library.db`).
