# GP2-TAroT
Repo for CS456 group project 2
# CS456 – Modern Cybersecurity: Mini Group Project 2 (Part 1)

A lightweight, cross-platform **Secure Notes Web Application** built using Python's standard library and SQLite. It implements **stateless-to-stateful HTTP session management** linking credential authentication to role-based and resource-ownership authorization as well as keeping a detailed list of logins.

## Local Application URL & Port

* **URL:** `http://localhost:8000` (binds to `127.0.0.1:8000`)

## Cross-Platform Setup & Run Instructions

This application uses **only Python 3.10+ standard libraries** (`http.server`, `sqlite3`, `secrets`, `hashlib`, `hmac`, `http.cookies`, `json`)—no external dependencies, virtual environments, or separate database servers are required. It runs identically on **Windows**, **macOS (Intel & Apple Silicon)**, and **Linux**.

### 1. Clone the Repository

```bash
git clone https://github.com/tuythoven/GP2-TAroT
cd GP2-TAroT
```

### 2. Start the Server

* **macOS / Linux:**

  ```bash
  python3 app.py
    Tested using python3.11 app.py
  ```

* **Windows (Command Prompt or PowerShell):**

  ```powershell
  python app.py
    Tested using python3.11 app.py
  ```

On startup, `app.py` automatically creates `notes.db` in the project directory, initializes the schema (`users`, `sessions`, `notes`), seeds the test accounts and sample notes, and starts listening at `http://localhost:8000`.

### 3. Access the Application

Open **`http://localhost:8000`** in any web browser to use the interactive UI, or interact directly with the JSON API endpoints using `curl` / HTTP client tools.

*(To reset the database to its initial seeded state at any time, stop the server with `Ctrl + C`, delete `notes.db`, and run `python app.py` again.)*

## Pre-Seeded Test Credentials

| Username | Password | Role / State | Pre-Seeded Resources | 
| :--- | :--- | :--- | :--- | 
| `user1` | `User1Pass!2026` | Standard User (`user`) | Note `#1` (`User1 Note`) | 
| `user2` | `User2Pass!2026` | Standard User (`user`) | Note `#2` (`User2 Note`) | 
| `admin` | `AdminPass!2026` | Administrator (`admin`) | Admin access across system stats & notes | 

* **Anonymous Visitor:** Unauthenticated state prior to login (or after logout).

## Endpoints & Protected Operations Overview

| Method | Endpoint | Required State / Role | Description | 
| :--- | :--- | :--- | :--- | 
| `GET` | `/` | Public / Anonymous | Serves the interactive browser client UI | 
| `GET` | `/api/me` | Public / Anonymous | Returns current session state (`anonymous`, `user`, or `admin`) | 
| `POST` | `/login` | Public / Anonymous | Verifies credentials, mints a fresh 256-bit `sid`, and sets an `HttpOnly` cookie | 
| `POST` | `/logout` | Authenticated (`user` / `admin`) | Revokes the server-side session (`revoked = 1`) and clears the cookie | 
| `GET` | `/notes` | Authenticated (`user` / `admin`) | Lists notes owned by the caller (or all notes for `admin`) | 
| `POST` | `/notes` | Authenticated (`user` / `admin`) | Creates a new private note bound to `session.user_id` | 
| `GET` | `/notes/<id>` | Owner or `admin` | **Protected Read:** Views a specific note (`401` unauth, `403` cross-user) | 
| `PUT` | `/notes/<id>` | Owner or `admin` | **Protected Update:** Edits a specific note (`401` unauth, `403` cross-user) | 
| `DELETE` | `/notes/<id>` | Owner or `admin` | **Protected Delete:** Deletes a specific note (`401` unauth, `403` cross-user) | 
| `GET` | `/admin/stats` | Administrator (`admin` only) | **Protected Admin Op:** Views user and note counts (`401` unauth, `403` non-admin) | 

## Repository Contents

* `app.py` — Single-file HTTP server, SQLite database initializer/seeder, server-side session manager, authorization guards, and embedded web UI.
* `README.md` — Setup instructions, local URL/port, and pre-seeded test account credentials.
* `GP2-TAroT_CS456_MP2_Part1_Spec.pdf` — Project specifications document containing team details, Quality Attribute Scenarios (QAS), measurable security requirements, architectural enforcement notes, and repository link.
