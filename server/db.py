#!/usr/bin/env python3
"""
SQLite Database Engine for DSCT Digital Evidence Relationship Analyzer
Relational Model as Formal Mathematical n-ary Relations:
- Schema represents relations as subsets of Cartesian products:
    Edges ⊆ Entities × Relations × Entities × Time × Weight × Provenance
- Implements:
    * Users & Role-Based Access Control (Admin, Investigator, Viewer)
    * Passwords hashed with PBKDF2-HMAC-SHA256 and unique per-user salts
    * Forensic Chain of Custody Audit Log (audit_logs table)
    * Strict constraints: CHECK(type IN ...), CHECK(rel IN ...), FOREIGN KEYs, UNIQUE(src, rel, dst, t)
    * Forensics provenance: source_file, added_at, hash verification
    * Indexes on (case_id, src), (case_id, dst), and audit_logs(timestamp)
    * SQL Recursive CTE (WITH RECURSIVE) for fixed-point transitive closure
    * Formal equivalence comparison: SQL Recursive CTE vs. Python Roy-Warshall algorithm
"""

import sqlite3
import os
import re
import sys
import json
import time
import hashlib
import secrets
from typing import Dict, List, Any, Tuple, Optional

DB_FILE = os.path.join(os.path.dirname(__file__), "forensics.db")

EMAIL_REGEX = re.compile(r"^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,63}$")
ALLOWED_ROLES = ("admin", "investigator", "viewer")
ALLOWED_ENTITY_TYPES = ("person", "device", "file", "account", "event", "ip")
ALLOWED_REL_TYPES = (
    "owns", "contains", "accessed", "accessed_by", "uses",
    "triggered", "connected_from", "logged_into", "modified",
    "transmitted_to", "operates", "downloaded", "harvested_tokens_for",
    "authenticated_to", "broadcasted", "beacons_to", "possesses",
    "deployed", "routed_funds_to", "deposited_in", "connected_via",
    "alias", "happened_before", "related_to",
)

# Constant-time dummy salt/hash used when an email is not found during login
DUMMY_SALT = "00112233445566778899aabbccddeeff"
DUMMY_HASH = "0" * 64


def normalize_email(email: str) -> str:
    """Canonical email normalization: trim whitespace and lowercase."""
    return (email or "").strip().lower()


def validate_password_policy(password: str) -> Tuple[bool, Optional[str]]:
    """Enforces password policy aligned 1:1 with the frontend AuthModal & UserProfileModal."""
    if not isinstance(password, str) or len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if len(password) > 128:
        return False, "Password must be 128 characters or fewer."
    if not re.search(r"[A-Z]", password):
        return False, "Password must include at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return False, "Password must include at least one lowercase letter."
    if not re.search(r"[0-9]", password):
        return False, "Password must include at least one number."
    if not re.search(r"[^A-Za-z0-9]", password):
        return False, "Password must include at least one special character."
    return True, None


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_FILE)
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.row_factory = sqlite3.Row
    return conn


def hash_password(password: str, salt: Optional[str] = None) -> Tuple[str, str]:
    """Hashes password with PBKDF2-HMAC-SHA256 using 100,000 iterations and salt"""
    if not salt:
        salt = secrets.token_hex(16)
    key = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode('utf-8'),
        salt.encode('utf-8'),
        100000
    )
    return key.hex(), salt


def verify_password(password: str, salt: str, expected_hash: str) -> bool:
    """Verifies a plain password against the stored salt and PBKDF2 hash"""
    computed_hash, _ = hash_password(password, salt)
    return secrets.compare_digest(computed_hash, expected_hash)

def init_db():
    """Initializes tables with formal n-ary relation constraints, foreign keys, and indexes"""
    conn = get_connection()
    cur = conn.cursor()

    # 1. Users Table (Authentication, RBAC & Email Verification)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        salt TEXT NOT NULL,
        role TEXT NOT NULL CHECK(role IN ('admin', 'investigator', 'viewer')),
        email_verified INTEGER NOT NULL DEFAULT 0,
        email_verified_at TEXT,
        created_at TEXT NOT NULL
    );
    """)

    # Safe forward migration for existing forensics.db files
    cur.execute("PRAGMA table_info(users);")
    user_cols = {row[1] for row in cur.fetchall()}
    if "email_verified" not in user_cols:
        cur.execute("ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 0;")
        cur.execute("UPDATE users SET email_verified = 1 WHERE id IN ('usr_admin', 'usr_investigator', 'usr_viewer');")
    if "email_verified_at" not in user_cols:
        cur.execute("ALTER TABLE users ADD COLUMN email_verified_at TEXT;")
        cur.execute("UPDATE users SET email_verified_at = created_at WHERE email_verified = 1 AND email_verified_at IS NULL;")

    # 1b. Single-use Email Verification Tokens Table (stores SHA-256 hash only)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS email_verification_tokens (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        token_hash TEXT UNIQUE NOT NULL,
        expires_at INTEGER NOT NULL,
        used_at TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );
    """)

    # 2. Cases Table
    cur.execute("""
    CREATE TABLE IF NOT EXISTS cases (
        id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        description TEXT,
        incident_type TEXT NOT NULL,
        sample_logs TEXT DEFAULT '',
        created_at TEXT NOT NULL
    );
    """)

    # Safe forward migration for cases.sample_logs on existing forensics.db files
    cur.execute("PRAGMA table_info(cases);")
    case_cols = {row[1] for row in cur.fetchall()}
    if "sample_logs" not in case_cols:
        cur.execute("ALTER TABLE cases ADD COLUMN sample_logs TEXT DEFAULT '';")

    # 3. Entities Table: Entity set as subset of Universe U
    cur.execute("""
    CREATE TABLE IF NOT EXISTS entities (
        id TEXT NOT NULL,
        case_id TEXT NOT NULL,
        name TEXT NOT NULL,
        type TEXT NOT NULL CHECK(type IN ('person', 'device', 'file', 'account', 'event', 'ip')),
        description TEXT,
        metadata TEXT,
        created_at TEXT NOT NULL,
        PRIMARY KEY (case_id, id),
        FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE
    );
    """)

    # 4. Edges Table: n-ary relation subset of (Entities × Predicates × Entities × Time × Weight × Provenance)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS edges (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL,
        src TEXT NOT NULL,
        rel TEXT NOT NULL CHECK(rel IN ('owns', 'contains', 'accessed', 'accessed_by', 'uses', 
                                        'triggered', 'connected_from', 'logged_into', 'modified', 
                                        'transmitted_to', 'operates', 'downloaded', 'harvested_tokens_for', 
                                        'authenticated_to', 'broadcasted', 'beacons_to', 'possesses', 
                                        'deployed', 'routed_funds_to', 'deposited_in', 'connected_via', 
                                        'alias', 'happened_before', 'related_to')),
        dst TEXT NOT NULL,
        t TEXT,
        w REAL DEFAULT 1.0,
        source_file TEXT DEFAULT 'evidence_manifest.log',
        added_at TEXT NOT NULL,
        FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE,
        FOREIGN KEY (case_id, src) REFERENCES entities(case_id, id) ON DELETE CASCADE,
        FOREIGN KEY (case_id, dst) REFERENCES entities(case_id, id) ON DELETE CASCADE,
        UNIQUE(case_id, src, rel, dst, t)
    );
    """)

    # 5. Chain of Custody Audit Log Table
    cur.execute("""
    CREATE TABLE IF NOT EXISTS audit_logs (
        id TEXT PRIMARY KEY,
        case_id TEXT,
        user_id TEXT,
        user_name TEXT,
        user_role TEXT,
        action TEXT NOT NULL,
        target_type TEXT NOT NULL,
        target_id TEXT NOT NULL,
        details TEXT,
        timestamp TEXT NOT NULL
    );
    """)

    # 6. Indexes
    cur.execute("CREATE INDEX IF NOT EXISTS idx_edges_case_src ON edges(case_id, src);")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_edges_case_dst ON edges(case_id, dst);")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_entities_case ON entities(case_id);")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_logs(timestamp DESC);")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_email_tokens_hash ON email_verification_tokens(token_hash);")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_email_tokens_user ON email_verification_tokens(user_id);")

    conn.commit()

    # Seed Default Users if none exist
    cur.execute("SELECT COUNT(*) FROM users;")
    if cur.fetchone()[0] == 0:
        seed_default_users(conn)

    # Seed Default Cases if none exist
    cur.execute("SELECT COUNT(*) FROM cases;")
    if cur.fetchone()[0] == 0:
        seed_default_cases(conn)

    conn.close()

def seed_default_users(conn: sqlite3.Connection):
    """Seeds default users representing the 3 RBAC roles (pre-verified for demo terminal access)"""
    cur = conn.cursor()
    now = "2026-03-24T10:00:00Z"

    default_users = [
        ("usr_admin", "Dr. Sarah Chen (Chief Administrator)", "admin@forensics.local", "Admin@1234", "admin"),
        ("usr_investigator", "Det. Alex Vance (Lead Cyber Investigator)", "investigator@forensics.local", "Investigate@1234", "investigator"),
        ("usr_viewer", "James Wilson (Court Evidence Auditor)", "viewer@forensics.local", "Viewer@1234", "viewer")
    ]

    for uid, name, email, plain_pw, role in default_users:
        h, s = hash_password(plain_pw)
        cur.execute("""
        INSERT INTO users (id, name, email, password_hash, salt, role, email_verified, email_verified_at, created_at)
        VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?);
        """, (uid, name, email, h, s, role, now, now))

    # Initial audit record
    cur.execute("""
    INSERT INTO audit_logs (id, case_id, user_id, user_name, user_role, action, target_type, target_id, details, timestamp)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
    """, (
        "audit_init",
        "system",
        "usr_admin",
        "Dr. Sarah Chen",
        "admin",
        "SYSTEM_INITIALIZATION",
        "system",
        "forensics.db",
        "Default forensic cryptographic keys, RBAC roles and database initialized.",
        now
    ))

    conn.commit()

def register_user(name: str, email: str, plain_password: str, requested_role: str = "viewer") -> Dict[str, Any]:
    """Registers a new user with email normalization, full password validation, and least-privilege 'viewer' role."""
    clean_name = (name or "").strip()
    clean_email = normalize_email(email)

    if len(clean_name) < 2 or len(clean_name) > 100:
        return {"status": "error", "code": "VALIDATION_ERROR", "message": "Full name must be between 2 and 100 characters."}
    if not clean_email or len(clean_email) > 254 or not EMAIL_REGEX.match(clean_email):
        return {"status": "error", "code": "VALIDATION_ERROR", "message": "Please enter a valid email address."}

    pw_ok, pw_err = validate_password_policy(plain_password)
    if not pw_ok:
        return {"status": "error", "code": "VALIDATION_ERROR", "message": pw_err}

    # Always assign least-privilege role on self-registration regardless of client payload
    assigned_role = "viewer"

    conn = get_connection()
    cur = conn.cursor()

    # Check email uniqueness case-insensitively on normalized email
    cur.execute("SELECT id FROM users WHERE LOWER(TRIM(email)) = ?;", (clean_email,))
    if cur.fetchone():
        conn.close()
        return {"status": "error", "code": "EMAIL_EXISTS", "message": "An account with this email address already exists."}

    user_id = f"usr_{secrets.token_hex(6)}"
    pw_hash, salt = hash_password(plain_password)
    now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())

    try:
        cur.execute("""
        INSERT INTO users (id, name, email, password_hash, salt, role, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?);
        """, (user_id, clean_name, clean_email, pw_hash, salt, assigned_role, now))

        # Log audit trail
        cur.execute("""
        INSERT INTO audit_logs (id, case_id, user_id, user_name, user_role, action, target_type, target_id, details, timestamp)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """, (
            f"audit_{secrets.token_hex(6)}",
            None,
            user_id,
            clean_name,
            assigned_role,
            "USER_REGISTERED",
            "user",
            user_id,
            f"User registered with least-privilege role '{assigned_role}'.",
            now
        ))
        conn.commit()
    except sqlite3.IntegrityError:
        conn.rollback()
        conn.close()
        return {"status": "error", "code": "EMAIL_EXISTS", "message": "An account with this email address already exists."}

    conn.close()

    return {
        "status": "success",
        "user": {
            "id": user_id,
            "name": clean_name,
            "email": clean_email,
            "role": assigned_role,
            "email_verified": False,
            "email_verified_at": None,
            "created_at": now
        }
    }


def authenticate_user(email: str, plain_password: str) -> Dict[str, Any]:
    """Authenticates user email and password with constant-time work and generic failure message."""
    clean_email = normalize_email(email)
    conn = get_connection()
    cur = conn.cursor()

    cur.execute("SELECT * FROM users WHERE LOWER(TRIM(email)) = ?;", (clean_email,))
    row = cur.fetchone()

    if not row:
        # Run dummy PBKDF2 verification to avoid timing-based account enumeration
        verify_password(plain_password or "", DUMMY_SALT, DUMMY_HASH)
        conn.close()
        return {"status": "error", "code": "INVALID_CREDENTIALS", "message": "Email or password is incorrect."}

    stored_user = dict(row)
    if not verify_password(plain_password or "", stored_user["salt"], stored_user["password_hash"]):
        conn.close()
        return {"status": "error", "code": "INVALID_CREDENTIALS", "message": "Email or password is incorrect."}

    # Log login event
    now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    cur.execute("""
    INSERT INTO audit_logs (id, case_id, user_id, user_name, user_role, action, target_type, target_id, details, timestamp)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
    """, (
        f"audit_{secrets.token_hex(6)}",
        None,
        stored_user["id"],
        stored_user["name"],
        stored_user["role"],
        "USER_LOGIN",
        "user",
        stored_user["id"],
        "Successful authentication into investigation terminal.",
        now
    ))
    conn.commit()
    conn.close()

    return {
        "status": "success",
        "user": {
            "id": stored_user["id"],
            "name": stored_user["name"],
            "email": stored_user["email"],
            "role": stored_user["role"],
            "email_verified": bool(stored_user.get("email_verified", 0)),
            "email_verified_at": stored_user.get("email_verified_at"),
            "created_at": stored_user["created_at"]
        }
    }


def _format_public_user(row: sqlite3.Row) -> Dict[str, Any]:
    d = dict(row)
    return {
        "id": d["id"],
        "name": d["name"],
        "email": d["email"],
        "role": d["role"],
        "email_verified": bool(d.get("email_verified", 0)),
        "email_verified_at": d.get("email_verified_at"),
        "created_at": d["created_at"],
    }


def hash_verification_token(raw_token: str) -> str:
    """Computes SHA-256 hex digest of a verification token so raw tokens are never stored in SQLite."""
    return hashlib.sha256((raw_token or "").strip().encode("utf-8")).hexdigest()


def create_verification_token(user_id: str, ttl_seconds: int = 1800) -> Dict[str, Any]:
    """Issues a time-limited, single-use email verification token and stores only its SHA-256 hash."""
    if not user_id:
        return {"status": "error", "code": "VALIDATION_ERROR", "message": "User ID is required."}

    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "SELECT id, name, email, role, email_verified, email_verified_at, created_at FROM users WHERE id = ?;",
        (user_id,),
    )
    row = cur.fetchone()
    if not row:
        conn.close()
        return {"status": "error", "code": "USER_NOT_FOUND", "message": "User account not found."}

    user = _format_public_user(row)
    if user["email_verified"]:
        conn.close()
        return {"status": "error", "code": "ALREADY_VERIFIED", "message": "Email address is already verified."}

    now_iso = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    expires_at = int(time.time()) + max(60, int(ttl_seconds))
    raw_token = secrets.token_urlsafe(32)
    token_hash = hash_verification_token(raw_token)
    token_id = f"evtok_{secrets.token_hex(6)}"

    # Invalidate any previously active unused tokens for this user
    cur.execute(
        "UPDATE email_verification_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL;",
        (now_iso, user_id),
    )
    cur.execute(
        """
        INSERT INTO email_verification_tokens (id, user_id, token_hash, expires_at, used_at, created_at)
        VALUES (?, ?, ?, ?, NULL, ?);
        """,
        (token_id, user_id, token_hash, expires_at, now_iso),
    )
    cur.execute(
        """
        INSERT INTO audit_logs (id, case_id, user_id, user_name, user_role, action, target_type, target_id, details, timestamp)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """,
        (
            f"audit_{secrets.token_hex(6)}",
            None,
            user["id"],
            user["name"],
            user["role"],
            "EMAIL_VERIFICATION_ISSUED",
            "user",
            user["id"],
            f"Single-use email verification token generated for {user['email']} (expires in {ttl_seconds // 60} min).",
            now_iso,
        ),
    )
    conn.commit()
    conn.close()

    return {
        "status": "success",
        "token": raw_token,
        "expires_at": expires_at,
        "expires_minutes": max(1, ttl_seconds // 60),
        "user": user,
    }


def verify_email_token(raw_token: str) -> Dict[str, Any]:
    """Validates a single-use verification token hash, marks email_verified=1, and invalidates tokens."""
    clean_token = (raw_token or "").strip()
    if len(clean_token) < 16 or len(clean_token) > 256:
        return {"status": "error", "code": "INVALID_TOKEN", "message": "Invalid verification token format."}

    token_hash = hash_verification_token(clean_token)
    conn = get_connection()
    cur = conn.cursor()

    cur.execute(
        """
        SELECT t.id AS tok_id, t.user_id, t.expires_at, t.used_at,
               u.id, u.name, u.email, u.role, u.email_verified, u.email_verified_at, u.created_at
        FROM email_verification_tokens t
        JOIN users u ON u.id = t.user_id
        WHERE t.token_hash = ?;
        """,
        (token_hash,),
    )
    row = cur.fetchone()
    if not row:
        conn.close()
        return {"status": "error", "code": "INVALID_TOKEN", "message": "Verification token is invalid or unrecognized."}

    now_ts = int(time.time())
    now_iso = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())

    if row["used_at"] is not None:
        conn.close()
        return {"status": "error", "code": "TOKEN_USED", "message": "This verification link or token has already been used or invalidated."}

    if now_ts > int(row["expires_at"]):
        # Explicitly invalidate expired token
        cur.execute("UPDATE email_verification_tokens SET used_at = ? WHERE id = ?;", (now_iso, row["tok_id"]))
        cur.execute(
            """
            INSERT INTO audit_logs (id, case_id, user_id, user_name, user_role, action, target_type, target_id, details, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                f"audit_{secrets.token_hex(6)}",
                None,
                row["id"],
                row["name"],
                row["role"],
                "EMAIL_VERIFICATION_EXPIRED",
                "user",
                row["id"],
                f"Expired email verification token rejected and invalidated for {row['email']}.",
                now_iso,
            ),
        )
        conn.commit()
        conn.close()
        return {"status": "error", "code": "TOKEN_EXPIRED", "message": "This verification token has expired. Request a new verification email."}

    # Atomically mark email verified and invalidate all open tokens for this user
    cur.execute(
        "UPDATE users SET email_verified = 1, email_verified_at = ? WHERE id = ?;",
        (now_iso, row["user_id"]),
    )
    cur.execute(
        "UPDATE email_verification_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL;",
        (now_iso, row["user_id"]),
    )
    cur.execute(
        """
        INSERT INTO audit_logs (id, case_id, user_id, user_name, user_role, action, target_type, target_id, details, timestamp)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """,
        (
            f"audit_{secrets.token_hex(6)}",
            None,
            row["id"],
            row["name"],
            row["role"],
            "EMAIL_VERIFIED",
            "user",
            row["id"],
            f"Verified email address {row['email']} via single-use cryptographic token.",
            now_iso,
        ),
    )
    conn.commit()

    cur.execute(
        "SELECT id, name, email, role, email_verified, email_verified_at, created_at FROM users WHERE id = ?;",
        (row["user_id"],),
    )
    updated_user = _format_public_user(cur.fetchone())
    conn.close()

    return {
        "status": "success",
        "message": f"Email address {updated_user['email']} has been verified.",
        "user": updated_user,
    }


def get_user_by_id(user_id: str) -> Dict[str, Any]:
    """Authoritative server-side user and role lookup by ID (never exposes password hash or salt)."""
    if not user_id:
        return {"status": "error", "message": "User ID is required."}
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "SELECT id, name, email, role, email_verified, email_verified_at, created_at FROM users WHERE id = ?;",
        (user_id,),
    )
    row = cur.fetchone()
    conn.close()
    if not row:
        return {"status": "error", "message": "User not found."}
    return {"status": "success", "user": _format_public_user(row)}


def get_user_by_email(email: str) -> Dict[str, Any]:
    """Looks up user by normalized email for server-side verification workflows."""
    clean_email = normalize_email(email)
    if not clean_email:
        return {"status": "error", "message": "Email is required."}
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "SELECT id, name, email, role, email_verified, email_verified_at, created_at FROM users WHERE LOWER(TRIM(email)) = ?;",
        (clean_email,),
    )
    row = cur.fetchone()
    conn.close()
    if not row:
        return {"status": "error", "message": "User not found."}
    return {"status": "success", "user": _format_public_user(row)}


def list_users() -> List[Dict[str, Any]]:
    """Lists all users for Admin RBAC governance (never exposes password hash or salt)."""
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT id, name, email, role, email_verified, email_verified_at, created_at FROM users ORDER BY created_at ASC;")
    rows = [_format_public_user(r) for r in cur.fetchall()]
    conn.close()
    return rows


def update_user_role(target_user_id: str, new_role: str, actor_id: str, actor_name: str, actor_role: str) -> Dict[str, Any]:
    """Updates a user's RBAC role authoritatively in SQLite (Admin-only via server.ts)."""
    if new_role not in ALLOWED_ROLES:
        return {"status": "error", "message": f"Invalid role '{new_role}'. Must be one of: admin, investigator, viewer."}

    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT id, name, email, role, email_verified, email_verified_at, created_at FROM users WHERE id = ?;", (target_user_id,))
    row = cur.fetchone()
    if not row:
        conn.close()
        return {"status": "error", "message": "Target user not found."}

    target = _format_public_user(row)
    if target["role"] == "admin" and new_role != "admin":
        cur.execute("SELECT COUNT(*) FROM users WHERE role = 'admin';")
        admin_count = cur.fetchone()[0]
        if admin_count <= 1:
            conn.close()
            return {"status": "error", "message": "Cannot demote the last remaining Administrator account."}

    cur.execute("UPDATE users SET role = ? WHERE id = ?;", (new_role, target_user_id))
    now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    cur.execute("""
    INSERT INTO audit_logs (id, case_id, user_id, user_name, user_role, action, target_type, target_id, details, timestamp)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
    """, (
        f"audit_{secrets.token_hex(6)}",
        None,
        actor_id,
        actor_name,
        actor_role,
        "USER_ROLE_UPDATED",
        "user",
        target_user_id,
        f"Role changed for {target['email']}: {target['role']} -> {new_role}.",
        now
    ))
    conn.commit()
    conn.close()

    target["role"] = new_role
    return {"status": "success", "user": target}


def change_user_password(user_id: str, old_password: str, new_password: str) -> Dict[str, Any]:
    """Changes password after verifying old password and enforcing password complexity policy."""
    pw_ok, pw_err = validate_password_policy(new_password)
    if not pw_ok:
        return {"status": "error", "code": "VALIDATION_ERROR", "message": pw_err}

    conn = get_connection()
    cur = conn.cursor()

    cur.execute("SELECT * FROM users WHERE id = ?;", (user_id,))
    row = cur.fetchone()
    if not row:
        conn.close()
        return {"status": "error", "message": "User not found."}

    user = dict(row)
    if not verify_password(old_password or "", user["salt"], user["password_hash"]):
        conn.close()
        return {"status": "error", "message": "Current password is incorrect."}

    if verify_password(new_password, user["salt"], user["password_hash"]):
        conn.close()
        return {"status": "error", "code": "VALIDATION_ERROR", "message": "New password must be different from your current password."}

    new_hash, new_salt = hash_password(new_password)
    cur.execute("""
    UPDATE users SET password_hash = ?, salt = ? WHERE id = ?;
    """, (new_hash, new_salt, user_id))

    now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    cur.execute("""
    INSERT INTO audit_logs (id, case_id, user_id, user_name, user_role, action, target_type, target_id, details, timestamp)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
    """, (
        f"audit_{secrets.token_hex(6)}",
        None,
        user_id,
        user["name"],
        user["role"],
        "PASSWORD_CHANGED",
        "user",
        user_id,
        "Credentials rotated with new cryptographic salt and hash.",
        now
    ))

    conn.commit()
    conn.close()
    return {"status": "success", "message": "Password successfully updated."}

def log_audit_action(case_id: Optional[str], user_id: str, user_name: str, user_role: str, action: str, target_type: str, target_id: str, details: str = ""):
    """Inserts a forensic chain of custody record into audit_logs"""
    conn = get_connection()
    cur = conn.cursor()
    now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    cur.execute("""
    INSERT INTO audit_logs (id, case_id, user_id, user_name, user_role, action, target_type, target_id, details, timestamp)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
    """, (f"audit_{secrets.token_hex(6)}", case_id, user_id, user_name, user_role, action, target_type, target_id, details, now))
    conn.commit()
    conn.close()

def get_audit_trail(case_id: Optional[str] = None, limit: int = 150) -> List[Dict[str, Any]]:
    """Fetches recent forensic chain-of-custody audit logs"""
    safe_limit = max(1, min(250, int(limit or 150)))
    conn = get_connection()
    cur = conn.cursor()
    if case_id:
        cur.execute("SELECT * FROM audit_logs WHERE case_id = ? OR case_id IS NULL ORDER BY timestamp DESC LIMIT ?;", (case_id, safe_limit))
    else:
        cur.execute("SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT ?;", (safe_limit,))
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows

def _canonical_demo_cases() -> List[Dict[str, Any]]:
    """Returns the 3 canonical forensic sample cases (matching frontend defaultCases.ts)."""
    return [
        {
            "id": "case-darkvault",
            "title": "Operation DarkVault: Insider Exfiltration",
            "description": "Investigation into unauthorized exfiltration of proprietary quantum encryption schemas from the research laboratory.",
            "incident_type": "Insider Threat & Intellectual Property Theft",
            "created_at": "2026-03-24T14:30:00Z",
            "sample_logs": "\n".join([
                "2026-03-24T14:32:00 [ALERT] user:alice logged_into device:Laptop1 | ip=192.168.1.105",
                "2026-03-24T14:35:12 [INFO] device:Laptop1 modified file:passwords.kdbx | hash=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "2026-03-24T14:41:00 [AUDIT] user:bob accessed file:passwords.kdbx | path=/var/shared/vault/secrets.kdbx",
                "2026-03-24T14:45:22 [TRANSFER] user:bob transmitted_to account:GhostWalletX | cve=CVE-2026-3829 email=contact@darkvault-leak.org",
                "2026-03-24T14:50:00 [EXTERNAL] connection_from ip=45.33.32.156 to ip=192.168.1.105",
            ]),
            "entities": [
                {"id": "PersonA", "name": "Person A (Alice)", "type": "person", "description": "Lead Cryptographer / System Custodian", "metadata": {"badge": "SEC-8921", "clearance": "Level 4"}},
                {"id": "Laptop1", "name": "Laptop 1 (ThinkPad X1)", "type": "device", "description": "Corporate issued laptop assigned to Alice", "metadata": {"mac": "00:1A:2B:3C:4D:5E", "os": "Debian Hardened"}},
                {"id": "FileX", "name": "File X (passwords.kdbx)", "type": "file", "description": "Master credentials database containing root keys", "metadata": {"size": "4.2 MB", "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}},
                {"id": "PersonB", "name": "Person B (Bob)", "type": "person", "description": "Contract DevOps Engineer with access logs", "metadata": {"badge": "EXT-1044", "clearance": "Level 2"}},
                {"id": "AccountY", "name": "Account Y (GhostWalletX)", "type": "account", "description": "Offshore encrypted crypto escrow account", "metadata": {"provider": "TornadoMixer", "currency": "Monero"}},
                {"id": "EventE1", "name": "Event E1 (Unauthorized Exfiltration)", "type": "event", "description": "High-volume outbound data transfer burst", "timestamp": "2026-03-24T14:45:00Z", "metadata": {"protocol": "SFTP over Tor"}},
                {"id": "IP_External", "name": "IP 45.33.32.156", "type": "ip", "description": "Known bulletproof exit node in Eastern Europe", "metadata": {"asn": "AS9009", "geo": "Bucharest, RO"}},
            ],
            "relations": [
                {"id": "rel_1", "source": "PersonA", "target": "Laptop1", "label": "owns", "timestamp": "2026-03-24T14:32:00Z", "confidence": 0.99, "source_file": "syslog_auth.log"},
                {"id": "rel_2", "source": "Laptop1", "target": "FileX", "label": "contains", "timestamp": "2026-03-24T14:35:12Z", "confidence": 0.95, "source_file": "disk_image_mft.csv"},
                {"id": "rel_3", "source": "FileX", "target": "PersonB", "label": "accessed_by", "timestamp": "2026-03-24T14:41:00Z", "confidence": 0.92, "source_file": "file_audit.log"},
                {"id": "rel_4", "source": "PersonB", "target": "AccountY", "label": "uses", "timestamp": "2026-03-24T14:45:22Z", "confidence": 0.88, "source_file": "network_pcap.pcap"},
                {"id": "rel_5", "source": "PersonB", "target": "EventE1", "label": "triggered", "timestamp": "2026-03-24T14:45:00Z", "confidence": 0.94, "source_file": "siem_alerts.json"},
                {"id": "rel_6", "source": "AccountY", "target": "IP_External", "label": "connected_from", "timestamp": "2026-03-24T14:50:00Z", "confidence": 0.85, "source_file": "proxy_access.log"},
            ],
        },
        {
            "id": "case-ransomware",
            "title": "Incident BlackByte: Domain Controller Ransomware",
            "description": "Lateral movement attack starting from a phishing email attachment to enterprise-wide active directory domain takeover.",
            "incident_type": "Ransomware & Active Directory Compromise",
            "created_at": "2026-03-28T09:10:00Z",
            "sample_logs": "\n".join([
                "2026-03-28T09:12:00 [EMAIL] phish_mail sent_to user:victim_finance | email=finance-update@spoof-corp.com",
                "2026-03-28T09:15:30 [PROC] workstation_fin01 executed file:invoice_macro.vbs | sha256=2b3e85e2b4d32e92c2df98c6913e6d1b7a2d488e01b36928e07a3c3e6cf0e357",
                "2026-03-28T09:30:00 [AUTH] workstation_fin01 brute_forced account:svc_domain_admin | cve=CVE-2026-1029",
                "2026-03-28T10:02:15 [C2] account:svc_domain_admin connected_to ip=194.165.16.88 | port=4444",
            ]),
            "entities": [
                {"id": "Victim1", "name": "Victim (Jane Doe)", "type": "person", "description": "Financial Accountant", "metadata": {"dept": "Finance"}},
                {"id": "Workstation1", "name": "Workstation FIN-01", "type": "device", "description": "Finance Department Endpoint", "metadata": {"ip": "10.0.4.12"}},
                {"id": "MalwareDoc", "name": "invoice_macro.vbs", "type": "file", "description": "Weaponized Word macro loader", "metadata": {"sha256": "2b3e85e2b4d32e92c2df98c6913e6d1b7a2d488e01b36928e07a3c3e6cf0e357"}},
                {"id": "AdminAccount", "name": "svc_domain_admin", "type": "account", "description": "Active Directory Privileged Service Account", "metadata": {"domain": "CORP.INTERNAL"}},
                {"id": "DomainController", "name": "DC-CORE-01", "type": "device", "description": "Primary Windows Domain Controller", "metadata": {"ip": "10.0.0.5"}},
                {"id": "C2_Server", "name": "C2 IP 194.165.16.88", "type": "ip", "description": "Command & Control Relay Server", "metadata": {"geo": "St. Petersburg, RU"}},
                {"id": "RansomEvent", "name": "Locker Deployment Event", "type": "event", "description": "GPO distributed Locker ransomware payload", "timestamp": "2026-03-28T10:15:00Z", "metadata": {}},
            ],
            "relations": [
                {"id": "rel-r1", "source": "Victim1", "target": "Workstation1", "label": "operates", "timestamp": "2026-03-28T09:12:00Z", "confidence": 0.99, "source_file": "ad_logon.evtx"},
                {"id": "rel-r2", "source": "Workstation1", "target": "MalwareDoc", "label": "downloaded", "timestamp": "2026-03-28T09:15:30Z", "confidence": 0.96, "source_file": "edr_proc.json"},
                {"id": "rel-r3", "source": "MalwareDoc", "target": "AdminAccount", "label": "harvested_tokens_for", "timestamp": "2026-03-28T09:30:00Z", "confidence": 0.89, "source_file": "lsass_audit.log"},
                {"id": "rel-r4", "source": "AdminAccount", "target": "DomainController", "label": "authenticated_to", "timestamp": "2026-03-28T09:44:00Z", "confidence": 0.97, "source_file": "dc_kerberos.evtx"},
                {"id": "rel-r5", "source": "DomainController", "target": "RansomEvent", "label": "broadcasted", "timestamp": "2026-03-28T10:15:00Z", "confidence": 0.95, "source_file": "gpo_deploy.log"},
                {"id": "rel-r6", "source": "DomainController", "target": "C2_Server", "label": "beacons_to", "timestamp": "2026-03-28T10:02:15Z", "confidence": 0.91, "source_file": "firewall_egress.log"},
            ],
        },
        {
            "id": "case-crypto",
            "title": "Operation CoinShadow: Cross-Chain Laundering",
            "description": "DeFi protocol flash loan drain and multi-hop cryptographic asset laundering across multiple wallets and bridges.",
            "incident_type": "Cyber Fraud & Cryptocurrency Laundering",
            "created_at": "2026-04-01T02:00:00Z",
            "sample_logs": "\n".join([
                "2026-04-01T02:00:10 [EXPLOIT] hacker_alias deployed smart_contract:DrainerV2 | cve=CVE-2026-7841",
                "2026-04-01T02:03:00 [TX] smart_contract:DrainerV2 extracted 1400 ETH to account:MuleWallet01",
                "2026-04-01T02:15:00 [BRIDGE] account:MuleWallet01 bridged_to account:PrivacyPoolZ",
                "2026-04-01T02:30:00 [VPN] connection logged from ip=185.220.101.5 to gateway:NodeExit",
            ]),
            "entities": [
                {"id": "SuspectShadow", "name": "Suspect (ZeroDay-X)", "type": "person", "description": "Anonymous Telegram Broker", "metadata": {}},
                {"id": "BurnerPhone", "name": "Burner Pixel 7", "type": "device", "description": "Hardware bound to Tor router", "metadata": {"imei": "354892019283741"}},
                {"id": "SmartContract", "name": "DrainerV2.sol", "type": "file", "description": "Reentrancy exploit contract", "metadata": {"sha256": "7fa0b9432e185c7efbf1892830a6e38202b21c437812903847291a0b9432e185"}},
                {"id": "MuleWallet", "name": "Wallet 0x71C...49b", "type": "account", "description": "Initial deposit intermediary wallet", "metadata": {}},
                {"id": "PrivacyPool", "name": "Railgun Privacy Pool", "type": "account", "description": "Zero-knowledge mixing pool", "metadata": {}},
                {"id": "VpnIP", "name": "IP 185.220.101.5", "type": "ip", "description": "Tor Exit Node / Bulletproof Proxy", "metadata": {}},
            ],
            "relations": [
                {"id": "rel-c1", "source": "SuspectShadow", "target": "BurnerPhone", "label": "possesses", "timestamp": "2026-04-01T01:55:00Z", "confidence": 0.96, "source_file": "mobile_ufed.xml"},
                {"id": "rel-c2", "source": "BurnerPhone", "target": "SmartContract", "label": "deployed", "timestamp": "2026-04-01T02:00:10Z", "confidence": 0.94, "source_file": "eth_trace.json"},
                {"id": "rel-c3", "source": "SmartContract", "target": "MuleWallet", "label": "routed_funds_to", "timestamp": "2026-04-01T02:03:00Z", "confidence": 0.98, "source_file": "chain_ledger.csv"},
                {"id": "rel-c4", "source": "MuleWallet", "target": "PrivacyPool", "label": "deposited_in", "timestamp": "2026-04-01T02:15:00Z", "confidence": 0.95, "source_file": "bridge_events.log"},
                {"id": "rel-c5", "source": "BurnerPhone", "target": "VpnIP", "label": "connected_via", "timestamp": "2026-04-01T02:30:00Z", "confidence": 0.89, "source_file": "vpn_gateway.log"},
            ],
        },
    ]


def _upsert_canonical_demo_cases(cur: sqlite3.Cursor) -> List[Dict[str, Any]]:
    """Atomically upserts all canonical sample forensic cases without deleting custom investigator cases."""
    restored_frontend: List[Dict[str, Any]] = []
    for case_spec in _canonical_demo_cases():
        cid = case_spec["id"]
        created_at = case_spec["created_at"]
        cur.execute(
            """
            INSERT OR REPLACE INTO cases (id, title, description, incident_type, sample_logs, created_at)
            VALUES (?, ?, ?, ?, ?, ?);
            """,
            (
                cid,
                case_spec["title"],
                case_spec["description"],
                case_spec["incident_type"],
                case_spec["sample_logs"],
                created_at,
            ),
        )
        cur.execute("DELETE FROM edges WHERE case_id = ?;", (cid,))
        cur.execute("DELETE FROM entities WHERE case_id = ?;", (cid,))

        entities_out: List[Dict[str, Any]] = []
        for ent in case_spec["entities"]:
            ets = ent.get("timestamp") or created_at
            emeta = ent.get("metadata") or {}
            cur.execute(
                """
                INSERT INTO entities (id, case_id, name, type, description, metadata, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    ent["id"],
                    cid,
                    ent["name"],
                    ent["type"],
                    ent["description"],
                    json.dumps(emeta),
                    ets,
                ),
            )
            entities_out.append({
                "id": ent["id"],
                "name": ent["name"],
                "type": ent["type"],
                "description": ent["description"],
                "timestamp": ets,
                "metadata": emeta,
            })

        relations_out: List[Dict[str, Any]] = []
        for rel in case_spec["relations"]:
            rts = rel.get("timestamp") or created_at
            conf = float(rel.get("confidence", 0.95))
            cur.execute(
                """
                INSERT OR REPLACE INTO edges (id, case_id, src, rel, dst, t, w, source_file, added_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    rel["id"],
                    cid,
                    rel["source"],
                    rel["label"],
                    rel["target"],
                    rts,
                    conf,
                    rel.get("source_file", "evidence_manifest.log"),
                    created_at,
                ),
            )
            relations_out.append({
                "id": rel["id"],
                "source": rel["source"],
                "target": rel["target"],
                "label": rel["label"],
                "confidence": conf,
                "timestamp": rts,
            })

        restored_frontend.append({
            "id": cid,
            "title": case_spec["title"],
            "incidentType": case_spec["incident_type"],
            "description": case_spec["description"],
            "sampleLogs": case_spec["sample_logs"],
            "entities": entities_out,
            "relations": relations_out,
        })
    return restored_frontend


def seed_default_cases(conn: sqlite3.Connection):
    """Seeds the initial forensic case studies into SQLite."""
    cur = conn.cursor()
    _upsert_canonical_demo_cases(cur)
    conn.commit()


def seed_demo_data(payload: Dict[str, Any]) -> Dict[str, Any]:
    """
    Non-destructive RBAC-protected demo seed/reset:
    Restores the 3 canonical forensic sample cases (with full entities, relations, and logs)
    and ensures baseline audit entries exist without deleting custom cases or breaking records.
    """
    actor_id = str(payload.get("actor_id") or "usr_system").strip()[:80]
    actor_name = str(payload.get("actor_name") or "Authorized Investigator").strip()[:120]
    actor_role = str(payload.get("actor_role") or "investigator").strip()[:32]
    now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())

    conn = get_connection()
    cur = conn.cursor()
    try:
        restored_cases = _upsert_canonical_demo_cases(cur)
        restored_ids = [c["id"] for c in restored_cases]

        # Ensure baseline system initialization audit record exists without duplicating or erasing history
        cur.execute(
            """
            INSERT OR IGNORE INTO audit_logs (id, case_id, user_id, user_name, user_role, action, target_type, target_id, details, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                "audit_init",
                "system",
                "usr_admin",
                "Dr. Sarah Chen",
                "admin",
                "SYSTEM_INITIALIZATION",
                "system",
                "forensics.db",
                "Default forensic cryptographic keys, RBAC roles and database initialized.",
                "2026-03-24T10:00:00Z",
            ),
        )

        cur.execute("SELECT COUNT(*) FROM cases;")
        total_cases = int(cur.fetchone()[0])
        preserved_custom = max(0, total_cases - len(restored_ids))
        total_entities = sum(len(c["entities"]) for c in restored_cases)
        total_relations = sum(len(c["relations"]) for c in restored_cases)

        cur.execute(
            """
            INSERT INTO audit_logs (id, case_id, user_id, user_name, user_role, action, target_type, target_id, details, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                f"audit_{secrets.token_hex(6)}",
                None,
                actor_id,
                actor_name,
                actor_role,
                "DEMO_DATA_SEEDED",
                "demo_dataset",
                "canonical_demo_cases",
                f"Restored {len(restored_ids)} sample forensic cases ({total_entities} entities, {total_relations} links) while preserving {preserved_custom} custom case(s) and existing audit records.",
                now,
            ),
        )
        conn.commit()
    except Exception as err:
        conn.rollback()
        conn.close()
        return {"status": "error", "code": "DB_ERROR", "message": f"Failed to restore demo dataset: {err}"}

    conn.close()
    return {
        "status": "success",
        "restored_case_ids": restored_ids,
        "restored_cases": restored_cases,
        "total_cases": total_cases,
        "preserved_custom_cases": preserved_custom,
        "message": f"Restored {len(restored_ids)} canonical demo forensic cases ({total_entities} entities, {total_relations} relations) while preserving {preserved_custom} custom case(s).",
    }

def get_all_cases() -> List[Dict[str, Any]]:
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("""
    SELECT c.*, 
           (SELECT COUNT(*) FROM entities WHERE case_id = c.id) AS entity_count,
           (SELECT COUNT(*) FROM edges WHERE case_id = c.id) AS relation_count
    FROM cases c 
    ORDER BY created_at DESC;
    """)
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def create_case(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Creates and persists a new forensic case with initial entities, edges, and audit log atomically."""
    title = str(payload.get("title") or "").strip()
    incident_type = str(payload.get("incidentType") or payload.get("incident_type") or "").strip()
    description = str(payload.get("description") or "").strip()
    sample_logs = str(payload.get("sampleLogs") or payload.get("sample_logs") or "")

    if len(title) < 3 or len(title) > 120:
        return {"status": "error", "code": "VALIDATION_ERROR", "message": "Case title must be between 3 and 120 characters."}
    if len(incident_type) < 2 or len(incident_type) > 100:
        return {"status": "error", "code": "VALIDATION_ERROR", "message": "Incident classification must be between 2 and 100 characters."}
    if len(description) > 1000:
        return {"status": "error", "code": "VALIDATION_ERROR", "message": "Case description must be 1,000 characters or fewer."}
    if len(sample_logs) > 20000:
        return {"status": "error", "code": "VALIDATION_ERROR", "message": "Initial forensic logs must be 20,000 characters or fewer."}

    raw_entities = payload.get("entities") or []
    raw_relations = payload.get("relations") or []
    if not isinstance(raw_entities, list) or len(raw_entities) > 100:
        return {"status": "error", "code": "VALIDATION_ERROR", "message": "Initial entities must be a list of at most 100 items."}
    if not isinstance(raw_relations, list) or len(raw_relations) > 250:
        return {"status": "error", "code": "VALIDATION_ERROR", "message": "Initial relations must be a list of at most 250 items."}

    case_id = f"case_{int(time.time())}_{secrets.token_hex(3)}"
    now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())

    actor_id = str(payload.get("actor_id") or "usr_system").strip()[:80]
    actor_name = str(payload.get("actor_name") or "Authorized Investigator").strip()[:120]
    actor_role = str(payload.get("actor_role") or "investigator").strip()[:32]

    conn = get_connection()
    cur = conn.cursor()

    try:
        cur.execute(
            """
            INSERT INTO cases (id, title, description, incident_type, sample_logs, created_at)
            VALUES (?, ?, ?, ?, ?, ?);
            """,
            (case_id, title, description, incident_type, sample_logs, now),
        )

        persisted_entities: List[Dict[str, Any]] = []
        valid_entity_ids = set()
        for idx, entity in enumerate(raw_entities):
            if not isinstance(entity, dict):
                continue
            eid = str(entity.get("id") or f"Entity_{idx + 1}").strip()[:100]
            ename = str(entity.get("name") or "").strip()[:200]
            if not eid or not ename or eid in valid_entity_ids:
                continue
            etype = str(entity.get("type") or "file").strip().lower()
            if etype not in ALLOWED_ENTITY_TYPES:
                etype = "file"
            edesc = str(entity.get("description") or "").strip()[:500]
            emeta = entity.get("metadata") if isinstance(entity.get("metadata"), dict) else {}
            ets = str(entity.get("timestamp") or now)[:64]

            valid_entity_ids.add(eid)
            cur.execute(
                """
                INSERT INTO entities (id, case_id, name, type, description, metadata, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?);
                """,
                (eid, case_id, ename, etype, edesc, json.dumps(emeta), ets),
            )
            persisted_entities.append({
                "id": eid,
                "name": ename,
                "type": etype,
                "description": edesc,
                "timestamp": ets,
                "metadata": emeta,
            })

        persisted_relations: List[Dict[str, Any]] = []
        for idx, rel in enumerate(raw_relations):
            if not isinstance(rel, dict):
                continue
            src = str(rel.get("source") or "").strip()
            dst = str(rel.get("target") or "").strip()
            if src not in valid_entity_ids or dst not in valid_entity_ids:
                continue
            predicate = str(rel.get("label") or "related_to").strip()
            if predicate not in ALLOWED_REL_TYPES:
                predicate = "related_to"
            rel_id = f"rel_{case_id}_{idx}_{secrets.token_hex(3)}"
            rts = str(rel.get("timestamp") or now)[:64]
            try:
                conf = float(rel.get("confidence", 0.95))
            except (TypeError, ValueError):
                conf = 0.95
            conf = max(0.0, min(1.0, conf))

            cur.execute(
                """
                INSERT OR IGNORE INTO edges (id, case_id, src, rel, dst, t, w, source_file, added_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (rel_id, case_id, src, predicate, dst, rts, conf, "case_initialization.manifest", now),
            )
            persisted_relations.append({
                "id": rel_id,
                "source": src,
                "target": dst,
                "label": predicate,
                "confidence": conf,
                "timestamp": rts,
            })

        cur.execute(
            """
            INSERT INTO audit_logs (id, case_id, user_id, user_name, user_role, action, target_type, target_id, details, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                f"audit_{secrets.token_hex(6)}",
                case_id,
                actor_id,
                actor_name,
                actor_role,
                "CREATE_CASE",
                "case",
                case_id,
                f"Initialized new forensic case '{title}' ({incident_type}) with {len(persisted_entities)} entities and {len(persisted_relations)} relations.",
                now,
            ),
        )

        conn.commit()
    except Exception as err:
        conn.rollback()
        conn.close()
        return {"status": "error", "code": "DB_ERROR", "message": f"Failed to persist new case: {err}"}

    conn.close()
    return {
        "status": "success",
        "case": {
            "id": case_id,
            "title": title,
            "incidentType": incident_type,
            "description": description,
            "sampleLogs": sample_logs,
            "entities": persisted_entities,
            "relations": persisted_relations,
            "created_at": now,
        },
    }


def clone_case(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Clones an existing case (from SQLite or fallback snapshot) atomically with audit logging."""
    source_id = str(payload.get("source_case_id") or "").strip()[:100]
    actor_id = str(payload.get("actor_id") or "usr_system").strip()[:80]
    actor_name = str(payload.get("actor_name") or "Authorized Investigator").strip()[:120]
    actor_role = str(payload.get("actor_role") or "investigator").strip()[:32]
    custom_title = str(payload.get("new_title") or "").strip()[:120]

    existing = get_case_data(source_id) if source_id else {}
    if existing and existing.get("case"):
        src_case = existing["case"]
        title = custom_title or f"{src_case['title'][:108]} (Copy)"
        incident_type = src_case.get("incident_type") or "Digital Forensic Investigation"
        description = src_case.get("description") or ""
        sample_logs = src_case.get("sample_logs") or ""
        entities = [
            {
                "id": e["id"],
                "name": e["name"],
                "type": e["type"],
                "description": e.get("description") or "",
                "timestamp": e.get("created_at") or "",
                "metadata": e.get("metadata") if isinstance(e.get("metadata"), dict) else {},
            }
            for e in existing.get("entities", [])
        ]
        relations = [
            {
                "source": r["src"],
                "target": r["dst"],
                "label": r["rel"],
                "confidence": r.get("w", 0.95),
                "timestamp": r.get("t") or "",
            }
            for r in existing.get("relations", [])
        ]
    else:
        fallback = payload.get("sourceCase")
        if not isinstance(fallback, dict) or not fallback.get("title"):
            return {"status": "error", "code": "NOT_FOUND", "message": f"Source case '{source_id}' not found."}
        title = custom_title or f"{str(fallback.get('title')).strip()[:108]} (Copy)"
        incident_type = str(fallback.get("incidentType") or "Digital Forensic Investigation").strip()[:100]
        description = str(fallback.get("description") or "").strip()[:1000]
        sample_logs = str(fallback.get("sampleLogs") or "")[:20000]
        entities = fallback.get("entities") if isinstance(fallback.get("entities"), list) else []
        relations = fallback.get("relations") if isinstance(fallback.get("relations"), list) else []

    created = create_case({
        "title": title,
        "incidentType": incident_type,
        "description": description,
        "sampleLogs": sample_logs,
        "entities": entities,
        "relations": relations,
        "actor_id": actor_id,
        "actor_name": actor_name,
        "actor_role": actor_role,
    })
    if created.get("status") != "success":
        return created

    cloned_case = created["case"]
    log_audit_action(
        cloned_case["id"],
        actor_id,
        actor_name,
        actor_role,
        "CLONE_CASE",
        "case",
        cloned_case["id"],
        f"Cloned forensic case from '{source_id or 'snapshot'}' into '{cloned_case['title']}'.",
    )
    return created


def delete_case(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Deletes a forensic case from SQLite (cascading entities & edges) and logs DELETE_CASE."""
    case_id = str(payload.get("case_id") or "").strip()[:100]
    actor_id = str(payload.get("actor_id") or "usr_system").strip()[:80]
    actor_name = str(payload.get("actor_name") or "Authorized Investigator").strip()[:120]
    actor_role = str(payload.get("actor_role") or "investigator").strip()[:32]

    if not case_id:
        return {"status": "error", "code": "VALIDATION_ERROR", "message": "Case ID is required."}

    conn = get_connection()
    cur = conn.cursor()

    cur.execute("SELECT id, title FROM cases WHERE id = ?;", (case_id,))
    row = cur.fetchone()
    now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())

    if row:
        cur.execute("SELECT COUNT(*) FROM cases;")
        total_cases = cur.fetchone()[0]
        if total_cases <= 1:
            conn.close()
            return {
                "status": "error",
                "code": "LAST_CASE_PROTECTED",
                "message": "Cannot delete the last remaining forensic case in the database.",
            }
        case_title = row["title"]
        cur.execute("DELETE FROM cases WHERE id = ?;", (case_id,))
    else:
        # Case may only have existed in client localStorage; still record authoritative audit trail
        case_title = str(payload.get("case_title") or case_id).strip()[:120]

    cur.execute(
        """
        INSERT INTO audit_logs (id, case_id, user_id, user_name, user_role, action, target_type, target_id, details, timestamp)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """,
        (
            f"audit_{secrets.token_hex(6)}",
            None,
            actor_id,
            actor_name,
            actor_role,
            "DELETE_CASE",
            "case",
            case_id,
            f"Deleted forensic case '{case_title}' ({case_id}).",
            now,
        ),
    )
    conn.commit()
    conn.close()
    return {"status": "success", "deleted_id": case_id, "title": case_title}

def get_case_data(case_id: str) -> Dict[str, Any]:
    conn = get_connection()
    cur = conn.cursor()
    
    cur.execute("SELECT * FROM cases WHERE id = ?;", (case_id,))
    case_row = cur.fetchone()
    if not case_row:
        conn.close()
        return {}

    cur.execute("SELECT * FROM entities WHERE case_id = ? ORDER BY id;", (case_id,))
    entities = []
    for r in cur.fetchall():
        e = dict(r)
        if e.get("metadata"):
            try:
                e["metadata"] = json.loads(e["metadata"])
            except:
                pass
        entities.append(e)

    cur.execute("SELECT * FROM edges WHERE case_id = ? ORDER BY id;", (case_id,))
    edges = [dict(r) for r in cur.fetchall()]

    conn.close()
    return {
        "case": dict(case_row),
        "entities": entities,
        "relations": edges
    }

def run_sql_recursive_transitive_closure(case_id: str) -> Dict[str, Any]:
    """Computes Transitive Closure using SQL Fixed-Point Recursion (WITH RECURSIVE)"""
    conn = get_connection()
    cur = conn.cursor()

    sql_query = """
    WITH RECURSIVE transitive_closure(src, dst, hops, path) AS (
        SELECT 
            src, 
            dst, 
            1 AS hops, 
            src || ' -> ' || dst AS path
        FROM edges
        WHERE case_id = ?

        UNION

        SELECT 
            tc.src, 
            e.dst, 
            tc.hops + 1 AS hops, 
            tc.path || ' -> ' || e.dst AS path
        FROM transitive_closure tc
        JOIN edges e ON tc.dst = e.src AND e.case_id = ?
        WHERE tc.hops < 8 AND tc.path NOT LIKE '%' || e.dst || '%'
    )
    SELECT 
        src, 
        dst, 
        MIN(hops) AS min_hops, 
        path,
        COUNT(*) AS alternate_paths_count
    FROM transitive_closure
    WHERE hops > 1
    GROUP BY src, dst
    ORDER BY min_hops, src, dst;
    """

    t0 = time.perf_counter()
    cur.execute(sql_query, (case_id, case_id))
    rows = cur.fetchall()
    elapsed_ms = (time.perf_counter() - t0) * 1000

    results = []
    for r in rows:
        results.append({
            "source": r["src"],
            "target": r["dst"],
            "hops": r["min_hops"],
            "path": r["path"].split(" -> "),
            "explanation": f"SQL WITH RECURSIVE transitive proof: {r['src']} reaches {r['dst']} in {r['min_hops']} hops ({r['path']})"
        })

    conn.close()
    return {
        "query_type": "SQL Recursive Common Table Expression (WITH RECURSIVE)",
        "sql_engine": "SQLite 3.37 Relational Fixed-Point",
        "elapsed_ms": round(elapsed_ms, 3),
        "indirect_connections": results,
        "count": len(results)
    }

def compare_sql_recursive_vs_warshall(case_id: str) -> Dict[str, Any]:
    """Formally compares SQL Recursive Query against Python Roy-Warshall algorithm"""
    case_data = get_case_data(case_id)
    if not case_data:
        return {"status": "error", "message": f"Case {case_id} not found"}

    entities = case_data["entities"]
    edges_raw = case_data["relations"]

    nodes = [e["id"] for e in entities]
    edges = [(r["src"], r["dst"], r["rel"]) for r in edges_raw]

    sql_res = run_sql_recursive_transitive_closure(case_id)
    sql_pairs = set((x["source"], x["target"]) for x in sql_res["indirect_connections"])

    from dsct_engine import run_warshall_transitive_closure
    t0 = time.perf_counter()
    warshall_res = run_warshall_transitive_closure(nodes, edges)
    warshall_time_ms = (time.perf_counter() - t0) * 1000
    warshall_pairs = set((x["source"], x["target"]) for x in warshall_res["indirect_connections"])

    are_identical = (sql_pairs == warshall_pairs)
    symmetric_diff = sql_pairs.symmetric_difference(warshall_pairs)

    return {
        "case_id": case_id,
        "mathematical_equivalence": are_identical,
        "equivalence_proof": (
            "MATHEMATICAL IDENTITY VERIFIED: E_SQL ≡ E_Warshall. "
            "Relational fixed-point recursion and Boolean matrix powers yield identical transitive closures."
            if are_identical else f"Discrepancies found in {len(symmetric_diff)} pairs."
        ),
        "sql_recursive": {
            "time_ms": sql_res["elapsed_ms"],
            "discovered_pairs_count": len(sql_pairs),
            "sample_paths": sql_res["indirect_connections"][:5]
        },
        "python_warshall": {
            "time_ms": round(warshall_time_ms, 3),
            "discovered_pairs_count": len(warshall_pairs),
            "sample_paths": warshall_res["indirect_connections"][:5]
        }
    }

def benchmark_sqlite_indexes() -> Dict[str, Any]:
    """Measures speed comparison: Indexed B-Tree lookups on (case_id, src) vs unindexed full table scan"""
    conn = get_connection()
    cur = conn.cursor()

    t0 = time.perf_counter()
    for _ in range(50):
        cur.execute("SELECT dst, rel FROM edges WHERE case_id = 'case-darkvault' AND src = 'PersonA';")
        _ = cur.fetchall()
    indexed_time_us = ((time.perf_counter() - t0) / 50) * 1_000_000

    t0 = time.perf_counter()
    for _ in range(50):
        cur.execute("SELECT dst, rel FROM edges NOT INDEXED WHERE case_id = 'case-darkvault' AND src = 'PersonA';")
        _ = cur.fetchall()
    unindexed_time_us = ((time.perf_counter() - t0) / 50) * 1_000_000

    conn.close()
    speedup = round(unindexed_time_us / max(indexed_time_us, 0.001), 2)
    return {
        "indexed_lookup_us": round(indexed_time_us, 2),
        "unindexed_scan_us": round(unindexed_time_us, 2),
        "speedup_factor": f"{speedup}x faster with B-Tree indexes (idx_edges_case_src)",
        "explanation": "B-Tree index provides O(log N) point lookup vs O(N) full relation scan."
    }

if __name__ == "__main__":
    init_db()
    if len(sys.argv) > 1:
        cmd = sys.argv[1]
        if cmd == "register":
            p = json.loads(sys.stdin.read())
            print(json.dumps(register_user(p.get("name", ""), p.get("email", ""), p.get("password", ""), "viewer")))
        elif cmd == "login":
            p = json.loads(sys.stdin.read())
            print(json.dumps(authenticate_user(p.get("email", ""), p.get("password", ""))))
        elif cmd == "get_user":
            uid = sys.argv[2] if len(sys.argv) > 2 else ""
            print(json.dumps(get_user_by_id(uid)))
        elif cmd == "get_user_by_email":
            p = json.loads(sys.stdin.read())
            print(json.dumps(get_user_by_email(p.get("email", ""))))
        elif cmd == "create_verification_token":
            p = json.loads(sys.stdin.read())
            print(json.dumps(create_verification_token(p.get("user_id", ""), int(p.get("ttl_seconds", 1800)))))
        elif cmd == "verify_email":
            p = json.loads(sys.stdin.read())
            print(json.dumps(verify_email_token(p.get("token", ""))))
        elif cmd == "list_users":
            print(json.dumps(list_users()))
        elif cmd == "update_role":
            p = json.loads(sys.stdin.read())
            print(json.dumps(update_user_role(
                p.get("target_user_id", ""),
                p.get("new_role", ""),
                p.get("actor_id", ""),
                p.get("actor_name", ""),
                p.get("actor_role", "admin"),
            )))
        elif cmd == "change_password":
            p = json.loads(sys.stdin.read())
            print(json.dumps(change_user_password(p.get("user_id", ""), p.get("old_password", ""), p.get("new_password", ""))))
        elif cmd == "audit_logs":
            case_id = sys.argv[2] if len(sys.argv) > 2 and sys.argv[2] != "all" else None
            limit_arg = int(sys.argv[3]) if len(sys.argv) > 3 and sys.argv[3].isdigit() else 150
            print(json.dumps(get_audit_trail(case_id, limit_arg)))
        elif cmd == "log_action":
            p = json.loads(sys.stdin.read())
            log_audit_action(p.get("case_id"), p.get("user_id", ""), p.get("user_name", ""), p.get("user_role", ""), p.get("action", ""), p.get("target_type", ""), p.get("target_id", ""), p.get("details", ""))
            print(json.dumps({"status": "success"}))
        elif cmd == "get_cases":
            print(json.dumps(get_all_cases(), indent=2))
        elif cmd == "get_case" and len(sys.argv) > 2:
            print(json.dumps(get_case_data(sys.argv[2]), indent=2))
        elif cmd == "compare" and len(sys.argv) > 2:
            print(json.dumps(compare_sql_recursive_vs_warshall(sys.argv[2]), indent=2))
        elif cmd == "benchmark":
            print(json.dumps(benchmark_sqlite_indexes(), indent=2))
        elif cmd == "create_case":
            p = json.loads(sys.stdin.read())
            print(json.dumps(create_case(p)))
        elif cmd == "clone_case":
            p = json.loads(sys.stdin.read())
            print(json.dumps(clone_case(p)))
        elif cmd == "delete_case":
            p = json.loads(sys.stdin.read())
            print(json.dumps(delete_case(p)))
        elif cmd == "seed_demo":
            p = json.loads(sys.stdin.read())
            print(json.dumps(seed_demo_data(p)))
        elif cmd == "sync":
            conn = None
            try:
                payload = json.loads(sys.stdin.read())
                case_id = str(payload.get("case_id", "case_custom")).strip()[:100] or "case_custom"
                case_title = str(payload.get("case_name") or payload.get("title") or "Custom Case").strip()[:200]
                now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
                conn = get_connection()
                cur = conn.cursor()

                cur.execute("SELECT created_at, sample_logs FROM cases WHERE id = ?;", (case_id,))
                existing_case = cur.fetchone()
                created_at = existing_case["created_at"] if existing_case else now
                existing_logs = existing_case["sample_logs"] if existing_case and existing_case["sample_logs"] is not None else ""
                next_logs = str(payload.get("sample_logs"))[:20000] if payload.get("sample_logs") is not None else existing_logs

                cur.execute(
                    "INSERT OR REPLACE INTO cases (id, title, description, incident_type, sample_logs, created_at) VALUES (?, ?, ?, ?, ?, ?);",
                    (
                        case_id,
                        case_title,
                        str(payload.get("description", ""))[:1000],
                        str(payload.get("incident_type", "Digital Forensic Investigation"))[:120],
                        next_logs,
                        created_at,
                    ),
                )

                # Replace entities & edges atomically for this case
                cur.execute("DELETE FROM edges WHERE case_id = ?;", (case_id,))
                cur.execute("DELETE FROM entities WHERE case_id = ?;", (case_id,))

                valid_entity_ids = set()
                for entity in payload.get("entities", []):
                    if not isinstance(entity, dict) or not entity.get("id") or not entity.get("name"):
                        continue
                    eid = str(entity["id"]).strip()[:100]
                    etype = entity.get("type", "file")
                    if etype not in ALLOWED_ENTITY_TYPES:
                        etype = "file"
                    valid_entity_ids.add(eid)
                    cur.execute(
                        "INSERT OR REPLACE INTO entities (id, case_id, name, type, description, metadata, created_at) VALUES (?, ?, ?, ?, ?, ?, ?);",
                        (
                            eid,
                            case_id,
                            str(entity["name"]).strip()[:200],
                            etype,
                            str(entity.get("description", ""))[:500],
                            json.dumps(entity.get("metadata", {})),
                            str(entity.get("timestamp") or now)[:64],
                        ),
                    )

                for idx, rel in enumerate(payload.get("relations", [])):
                    if not isinstance(rel, dict):
                        continue
                    src = str(rel.get("source", "")).strip()
                    dst = str(rel.get("target", "")).strip()
                    if src not in valid_entity_ids or dst not in valid_entity_ids:
                        continue
                    predicate = str(rel.get("label", "related_to")).strip()
                    if predicate not in ALLOWED_REL_TYPES:
                        predicate = "related_to"
                    rel_id = str(rel.get("id") or f"rel_{idx}_{secrets.token_hex(4)}").strip()[:100]
                    cur.execute(
                        "INSERT OR REPLACE INTO edges (id, case_id, src, rel, dst, t, w, source_file, added_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);",
                        (
                            rel_id,
                            case_id,
                            src,
                            predicate,
                            dst,
                            str(rel.get("timestamp") or now)[:64],
                            float(rel.get("confidence", 1.0)) if rel.get("confidence") is not None else 1.0,
                            "evidence_manifest.log",
                            now,
                        ),
                    )

                conn.commit()
                conn.close()
                print(json.dumps({"status": "success", "message": f"Case {case_id} synced into SQLite database."}))
            except Exception as err:
                if conn:
                    conn.rollback()
                    conn.close()
                print(json.dumps({"status": "error", "message": str(err)}), file=sys.stderr)
                sys.exit(1)
        else:
            print(json.dumps({"status": "unknown_command"}))
    else:
        print("Forensics SQLite database initialized successfully.")
        print("Cases:", len(get_all_cases()))
