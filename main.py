import os
import secrets
from datetime import datetime, timedelta, timezone

from authlib.integrations.starlette_client import OAuth, OAuthError
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Request
from jwt.exceptions import InvalidTokenError
from sqlalchemy.orm import Session
from starlette.middleware.sessions import SessionMiddleware

from auth import (
    REFRESH_TOKEN_EXPIRE_DAYS,
    create_access_token,
    create_refresh_token,
    get_current_user,
    hash_refresh_token,
    password_hashing,
    require_admin,
    require_roles,
    require_user,
    verify_password,
    verify_token_payload,
)
from database import Base, engine, get_db
from models import RefreshToken, User
from schemas import RefreshTokenRequest, UserCreate, UserLogin

load_dotenv()

app = FastAPI(title="User Auth System")

# Create tables if they do not exist
Base.metadata.create_all(bind=engine)

SESSION_SECRET_KEY = os.getenv("SESSION_SECRET_KEY") or os.getenv("SECRET_KEY")
if not SESSION_SECRET_KEY:
    raise ValueError("SESSION_SECRET_KEY or SECRET_KEY must be set in .env")

app.add_middleware(SessionMiddleware, secret_key=SESSION_SECRET_KEY, same_site="lax")

# Google OAuth setup
GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID")
GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET")
GOOGLE_REDIRECT_URI = os.getenv("GOOGLE_REDIRECT_URI")

oauth = OAuth()
if GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET:
    oauth.register(
        name="google",
        client_id=GOOGLE_CLIENT_ID,
        client_secret=GOOGLE_CLIENT_SECRET,
        server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
        client_kwargs={"scope": "openid email profile"},
    )


def issue_tokens(user: User, db: Session) -> dict:
    access_token = create_access_token(user.id)
    refresh_token = create_refresh_token(user.id)
    token_hash = hash_refresh_token(refresh_token)

    new_refresh_token = RefreshToken(
        user_id=user.id,
        token_hash=token_hash,
        expires_at=datetime.now(timezone.utc) + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS),
    )
    db.add(new_refresh_token)
    db.commit()

    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
    }


@app.get("/")
def home():
    return {"message": "User Auth System API is running", "docs": "/docs"}


@app.post("/register", status_code=201)
def register(user_data: UserCreate, db: Session = Depends(get_db)):
    email = user_data.email.strip().lower()
    existing_user = db.query(User).filter(User.email == email).first()
    if existing_user:
        raise HTTPException(status_code=409, detail="Email already registered")

    new_user = User(
        email=email,
        password_hash=password_hashing(user_data.password),
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    return {
        "message": "User registered successfully",
        "user_id": new_user.id,
    }


@app.post("/login")
def login(user_data: UserLogin, db: Session = Depends(get_db)):
    email = user_data.email.strip().lower()
    user = db.query(User).filter(User.email == email).first()
    if not user or not verify_password(user_data.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid email or password")

    return issue_tokens(user, db)


@app.post("/refresh")
def refresh_access_token(
    token_data: RefreshTokenRequest,
    db: Session = Depends(get_db),
):
    refresh_token = token_data.refresh_token
    try:
        payload = verify_token_payload(refresh_token)
    except InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid or expired refresh token")

    if payload.get("type") != "refresh":
        raise HTTPException(status_code=401, detail="Invalid refresh token")

    try:
        user_id = int(payload.get("sub"))
    except (TypeError, ValueError):
        raise HTTPException(status_code=401, detail="Invalid token subject")

    token_hash = hash_refresh_token(refresh_token)
    stored_token = (
        db.query(RefreshToken)
        .filter(
            RefreshToken.user_id == user_id,
            RefreshToken.token_hash == token_hash,
        )
        .first()
    )
    if not stored_token:
        raise HTTPException(status_code=401, detail="Refresh token not found")
    if stored_token.revoked:
        raise HTTPException(status_code=401, detail="Refresh token revoked")
    if stored_token.expires_at <= datetime.now(timezone.utc):
        raise HTTPException(status_code=401, detail="Refresh token expired")

    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=401, detail="User not found")

    stored_token.revoked = True
    return issue_tokens(user, db)


@app.post("/logout")
def logout(token_data: RefreshTokenRequest, db: Session = Depends(get_db)):
    refresh_token = token_data.refresh_token
    try:
        payload = verify_token_payload(refresh_token)
    except InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid or expired refresh token")

    if payload.get("type") != "refresh":
        raise HTTPException(status_code=401, detail="Invalid refresh token")

    token_hash = hash_refresh_token(refresh_token)
    stored_token = (
        db.query(RefreshToken)
        .filter(RefreshToken.token_hash == token_hash)
        .first()
    )
    if not stored_token:
        raise HTTPException(status_code=401, detail="Refresh token not found")
    if stored_token.revoked:
        raise HTTPException(status_code=401, detail="Refresh token already revoked")

    stored_token.revoked = True
    db.commit()
    return {"message": "Logged out successfully"}


@app.get("/auth/google/login")
async def google_login(request: Request):
    if not GOOGLE_CLIENT_ID or not GOOGLE_CLIENT_SECRET:
        raise HTTPException(status_code=503, detail="Google OAuth is not configured")
    redirect_uri = GOOGLE_REDIRECT_URI or str(request.url_for("google_callback"))
    return await oauth.google.authorize_redirect(request, redirect_uri)


@app.get("/auth/google/callback")
async def google_callback(request: Request, db: Session = Depends(get_db)):
    if not GOOGLE_CLIENT_ID or not GOOGLE_CLIENT_SECRET:
        raise HTTPException(status_code=503, detail="Google OAuth is not configured")

    try:
        token = await oauth.google.authorize_access_token(request)
    except OAuthError:
        raise HTTPException(status_code=401, detail="Google authentication failed")

    user_info = token.get("userinfo")
    if not user_info:
        user_info = await oauth.google.userinfo(token=token)

    if not user_info or not user_info.get("email_verified"):
        raise HTTPException(status_code=400, detail="Google email is not verified")

    email = user_info.get("email", "").strip().lower()
    if not email:
        raise HTTPException(status_code=400, detail="Email not returned by Google")

    user = db.query(User).filter(User.email == email).first()
    if not user:
        user = User(
            email=email,
            password_hash=password_hashing(secrets.token_urlsafe(32)),
        )
        db.add(user)
        db.commit()
        db.refresh(user)

    tokens = issue_tokens(user, db)
    return {
        "message": "Google login successful",
        "email": user.email,
        **tokens,
    }


@app.get("/profile")
def profile(current_user: User = Depends(get_current_user)):
    return {
        "id": current_user.id,
        "email": current_user.email,
        "role": current_user.role,
    }


@app.get("/admin-dashboard")
def admin_dashboard(current_user: User = Depends(require_admin)):
    return {
        "message": "Welcome to Admin Dashboard",
        "email": current_user.email,
    }


@app.get("/user-dashboard")
def user_dashboard(current_user: User = Depends(require_user)):
    return {
        "message": "Welcome to User Dashboard",
        "email": current_user.email,
    }


@app.get("/manager-dashboard")
def manager_dashboard(
    current_user: User = Depends(require_roles("admin", "manager")),
):
    return {
        "message": "Access granted",
        "email": current_user.email,
    }
