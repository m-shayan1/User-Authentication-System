# User Authentication System

A clean FastAPI authentication backend using **PostgreSQL**, **SQLAlchemy**, **Argon2**, **JWT (HS256 / RS256)**, **Role-Based Access Control (RBAC)**, and **Google OAuth 2.0**.

## Features

- User registration and login with Argon2 password hashing
- JWT access tokens and refresh token rotation stored in PostgreSQL (SHA-256 hashed)
- Logout with refresh token revocation
- Role-based routes (`user`, `admin`, `manager`)
- Google OAuth 2.0 login and callback
- Supports both `HS256` and `RS256` JWT algorithms

## Project Structure

```text
User-Authentication-System/
├── .gitignore          # Files ignored by Git (.env, *.pem, venv, etc.)
├── auth.py             # Password hashing, JWT helpers, and role checks
├── database.py         # PostgreSQL SQLAlchemy engine and session
├── generate_keys.py    # Generates private.pem & public.pem for RS256
├── main.py             # FastAPI app and API endpoints
├── models.py           # User and RefreshToken SQLAlchemy models
├── requirements.txt    # Python dependencies
└── schemas.py          # Pydantic request schemas
```

## Setup

### 1. Clone the repository

```bash
git clone https://github.com/m-shayan1/User-Authentication-System.git
cd User-Authentication-System
```

### 2. Create virtual environment and install dependencies

```bash
python -m venv venv
```

Activate it on Windows:

```powershell
.\venv\Scripts\Activate.ps1
```

Install packages:

```bash
pip install -r requirements.txt
```

### 3. Configure `.env`

Create a `.env` file in the project root and set your environment variables:

```env
DATABASE_URL=
SECRET_KEY=
SESSION_SECRET_KEY=
JWT_ALGORITHM=
ACCESS_TOKEN_EXPIRE_MINUTES=
REFRESH_TOKEN_EXPIRE_DAYS=
GOOGLE_CLIENT_ID=
GOOGLE_CLIENT_SECRET=
GOOGLE_REDIRECT_URI=
```

Generate a strong `SECRET_KEY`:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

*(Optional)* If you set `JWT_ALGORITHM=RS256` in `.env`, generate RSA keys first:

```bash
python generate_keys.py
```

### 4. Run the server

```bash
uvicorn main:app --reload
```

Open Swagger docs in your browser at `http://127.0.0.1:8000/docs`.

### 5. Google OAuth Setup (Optional)

1. Add `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and `GOOGLE_REDIRECT_URI` to your `.env` file (never commit `.env`).
2. In Google Cloud Console, add `http://127.0.0.1:8000/auth/google/callback` under **Authorized redirect URIs**.
3. Open `http://127.0.0.1:8000/auth/google/login` in your browser (use the same host `127.0.0.1` as the redirect URI so the session cookie matches).

## API Endpoints

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/` | API status message |
| `POST` | `/register` | Register a new user |
| `POST` | `/login` | Login and get access + refresh tokens |
| `POST` | `/refresh` | Rotate refresh token and get new tokens |
| `POST` | `/logout` | Revoke refresh token |
| `GET` | `/auth/google/login` | Start Google OAuth login |
| `GET` | `/auth/google/callback` | Google OAuth callback |
| `GET` | `/profile` | Get current logged-in user profile |
| `GET` | `/user-dashboard` | User-only route |
| `GET` | `/admin-dashboard` | Admin-only route |
| `GET` | `/manager-dashboard` | Admin or Manager route |
