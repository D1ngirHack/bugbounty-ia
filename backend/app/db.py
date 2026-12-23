"""SQLite persistence layer (stdlib only, cross-platform)."""
import json
import os
import re
import sqlite3
import tempfile
import threading
import uuid
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

DATA_DIR = Path(os.environ.get("BUGBOUNTY_DATA") or (Path(__file__).resolve().parent.parent / "data"))
REPORTS_DIR = DATA_DIR / "reports"
SCREENSHOTS_DIR = DATA_DIR / "screenshots"
for directory in (DATA_DIR, REPORTS_DIR, SCREENSHOTS_DIR):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)

# User-facing, tidy per-project workspace on disk (next to the app), so the
# researcher can clone/download things and find evidence/reports organised by
# project. Separate from DATA_DIR (the app's internal storage).
PROJECTS_ROOT = Path(__file__).resolve().parents[2] / "Proyectos"


def safe_dirname(name: str) -> str:
    """A filesystem-safe folder name derived from a project name (no traversal)."""
    name = (name or "").strip()
    # Drop path separators, control chars and other characters awkward on disk.
    name = re.sub(r'[\\/\x00-\x1f<>:"|?*]+', " ", name)
    name = re.sub(r"\s+", " ", name).strip().strip(".")
    name = name[:120].strip()
    return name or "proyecto"


def project_dir(name: str) -> Path:
    return PROJECTS_ROOT / safe_dirname(name)


def ensure_project_dirs(name: str) -> dict:
    """Create Proyectos/<name>/{evidencias,reportes} and return the paths.

    Best-effort: never raises (a disk/permission error must not break project
    creation). Returns {base, evidencias, reportes} or {} on failure.
    """
    try:
        base = project_dir(name)
        evidencias = base / "evidencias"
        reportes = base / "reportes"
        for d in (base, evidencias, reportes):
            d.mkdir(parents=True, exist_ok=True)
        return {"base": base, "evidencias": evidencias, "reportes": reportes}
    except OSError:
        return {}

_lock = threading.Lock()
_conn = sqlite3.connect(str(DATA_DIR / "app.db"), check_same_thread=False)
_conn.row_factory = sqlite3.Row
# Overwritten or deleted data (an old plain password, say) is zeroed, not left in free pages.
_conn.execute("PRAGMA secure_delete = ON")


def _owner_only(path):
    """The database holds API keys and findings: only its owner may read it."""
    if os.name == "posix":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


_owner_only(DATA_DIR / "app.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    platform TEXT DEFAULT 'hackerone',
    program_url TEXT DEFAULT '',
    description TEXT DEFAULT '',
    report_language TEXT DEFAULT 'en',
    in_scope TEXT DEFAULT '[]',
    out_scope TEXT DEFAULT '[]',
    rules TEXT DEFAULT '',
    rate_limit INTEGER DEFAULT 10,
    require_approval INTEGER DEFAULT 0,
    auto_pipeline INTEGER DEFAULT 1,
    created_at TEXT,
    updated_at TEXT
);
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    objective TEXT DEFAULT '',
    phases TEXT DEFAULT '[]',
    status TEXT DEFAULT 'pending',
    plan_source TEXT DEFAULT 'builtin',
    summary TEXT DEFAULT '',
    error TEXT DEFAULT '',
    created_at TEXT,
    finished_at TEXT
);
CREATE TABLE IF NOT EXISTS steps (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    idx INTEGER DEFAULT 0,
    phase TEXT DEFAULT '',
    title TEXT DEFAULT '',
    tool TEXT DEFAULT '',
    command TEXT DEFAULT '',
    target TEXT DEFAULT '',
    purpose TEXT DEFAULT '',
    status TEXT DEFAULT 'pending',
    output TEXT DEFAULT '',
    exit_code INTEGER,
    guide TEXT DEFAULT '',
    reason TEXT DEFAULT '',
    needs TEXT DEFAULT '[]',
    created_at TEXT,
    finished_at TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    scan_id TEXT,
    title TEXT NOT NULL,
    severity TEXT DEFAULT 'info',
    cvss REAL,
    cvss_vector TEXT DEFAULT '',
    cwe TEXT DEFAULT '',
    asset TEXT DEFAULT '',
    vuln_type TEXT DEFAULT '',
    description TEXT DEFAULT '',
    impact TEXT DEFAULT '',
    remediation TEXT DEFAULT '',
    reproduction TEXT DEFAULT '[]',
    guide TEXT DEFAULT '',
    evidence TEXT DEFAULT '',
    screenshots TEXT DEFAULT '[]',
    status TEXT DEFAULT 'draft',
    source TEXT DEFAULT 'manual',
    dup_score INTEGER,
    dup_risk TEXT DEFAULT '',
    dup_notes TEXT DEFAULT '',
    report_worthy TEXT DEFAULT '',
    priority TEXT DEFAULT '',
    payout_min INTEGER,
    payout_max INTEGER,
    payout_currency TEXT DEFAULT '',
    payout_notes TEXT DEFAULT '',
    payout_table TEXT DEFAULT '[]',
    program_type TEXT DEFAULT '',
    asset_scope TEXT DEFAULT '',
    owasp TEXT DEFAULT '',
    last_retest_at TEXT DEFAULT '',
    last_retest_verdict TEXT DEFAULT '',
    retest_count INTEGER DEFAULT 0,
    created_at TEXT,
    updated_at TEXT
);
CREATE TABLE IF NOT EXISTS finding_evidence (
    id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    kind TEXT DEFAULT 'http_exchange',
    title TEXT DEFAULT '',
    method TEXT DEFAULT '',
    url TEXT DEFAULT '',
    status_code INTEGER,
    request TEXT DEFAULT '',
    response TEXT DEFAULT '',
    output TEXT DEFAULT '',
    source TEXT DEFAULT 'manual',
    created_at TEXT
);
CREATE INDEX IF NOT EXISTS finding_evidence_finding ON finding_evidence (finding_id, created_at);
CREATE TABLE IF NOT EXISTS browser_cookies (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    session_id TEXT DEFAULT '',
    account TEXT DEFAULT '',
    host TEXT DEFAULT '',
    cookies TEXT DEFAULT '{}',
    created_at TEXT,
    updated_at TEXT
);
CREATE INDEX IF NOT EXISTS browser_cookies_project ON browser_cookies (project_id, updated_at);
CREATE TABLE IF NOT EXISTS exploration_log (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    finding_id TEXT DEFAULT '',
    hypothesis_id TEXT DEFAULT '',
    action TEXT DEFAULT '',
    status TEXT DEFAULT '',
    detail TEXT DEFAULT '',
    created_at TEXT
);
CREATE INDEX IF NOT EXISTS exploration_log_project ON exploration_log (project_id, created_at);
CREATE TABLE IF NOT EXISTS approval_log (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    finding_id TEXT DEFAULT '',
    action TEXT DEFAULT '',
    detail TEXT DEFAULT '',
    status TEXT DEFAULT 'pending',
    decided_by TEXT DEFAULT '',
    created_at TEXT,
    decided_at TEXT
);
CREATE INDEX IF NOT EXISTS approval_log_project ON approval_log (project_id, created_at);
CREATE TABLE IF NOT EXISTS hypotheses (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    scan_id TEXT,
    title TEXT NOT NULL,
    asset TEXT DEFAULT '',
    category TEXT DEFAULT 'logic',
    priority TEXT DEFAULT 'medium',
    rationale TEXT DEFAULT '',
    checklist TEXT DEFAULT '[]',
    status TEXT DEFAULT 'open',
    source TEXT DEFAULT 'ai',
    created_at TEXT,
    updated_at TEXT
);
CREATE TABLE IF NOT EXISTS checklists (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    template TEXT DEFAULT '',
    title TEXT DEFAULT '',
    asset TEXT DEFAULT '',
    items TEXT DEFAULT '[]',
    created_at TEXT,
    updated_at TEXT
);
CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    name TEXT NOT NULL,
    email TEXT DEFAULT '',
    username TEXT DEFAULT '',
    password TEXT DEFAULT '',
    role TEXT DEFAULT '',
    notes TEXT DEFAULT '',
    created_at TEXT
);
CREATE TABLE IF NOT EXISTS project_sessions (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    name TEXT DEFAULT '',
    cookies TEXT DEFAULT '{}',
    headers TEXT DEFAULT '{}',
    cookies_b TEXT DEFAULT '{}',
    headers_b TEXT DEFAULT '{}',
    created_at TEXT,
    updated_at TEXT
);
CREATE TABLE IF NOT EXISTS browser_sessions (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    status TEXT DEFAULT 'opening',
    reason TEXT DEFAULT '',
    url TEXT DEFAULT '',
    capture TEXT DEFAULT '',
    blocked TEXT DEFAULT '{}',
    external TEXT DEFAULT '[]',
    created_at TEXT,
    finished_at TEXT
);
CREATE TABLE IF NOT EXISTS browser_actions (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    account TEXT DEFAULT '',
    action TEXT DEFAULT '',
    detail TEXT DEFAULT '',
    motive TEXT DEFAULT '',
    status TEXT DEFAULT 'done',
    result TEXT DEFAULT '',
    created_at TEXT
);
CREATE TABLE IF NOT EXISTS browser_requests (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    num INTEGER,
    account TEXT DEFAULT '',
    method TEXT DEFAULT '',
    url TEXT DEFAULT '',
    host TEXT DEFAULT '',
    status INTEGER,
    content_type TEXT DEFAULT '',
    size INTEGER DEFAULT 0,
    location TEXT DEFAULT '',
    body TEXT DEFAULT '',
    request_headers TEXT DEFAULT '[]',
    request_body TEXT DEFAULT '',
    response_headers TEXT DEFAULT '[]',
    duration_ms INTEGER DEFAULT 0,
    error TEXT DEFAULT '',
    created_at TEXT
);
CREATE TABLE IF NOT EXISTS browser_permissions (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    account TEXT DEFAULT '',
    pattern TEXT DEFAULT '',
    request TEXT DEFAULT '{}',
    count INTEGER DEFAULT 1,
    status TEXT DEFAULT 'waiting',
    expires_at TEXT DEFAULT '',
    created_at TEXT,
    answered_at TEXT
);
CREATE INDEX IF NOT EXISTS browser_requests_session ON browser_requests (session_id, num);
CREATE TABLE IF NOT EXISTS kv (
    key TEXT PRIMARY KEY,
    value TEXT
);
"""

# Columns added after v1.0 — migrated automatically on startup.
MIGRATIONS = {
    "projects": [("rate_limit", "INTEGER DEFAULT 10"), ("require_approval", "INTEGER DEFAULT 0"), ("auto_pipeline", "INTEGER DEFAULT 1")],
    "project_sessions": [("cookies_b", "TEXT DEFAULT '{}'"), ("headers_b", "TEXT DEFAULT '{}'")],
    "steps": [("reason", "TEXT DEFAULT ''"), ("needs", "TEXT DEFAULT '[]'")],
    "findings": [
        ("dup_score", "INTEGER"),
        ("dup_risk", "TEXT DEFAULT ''"),
        ("dup_notes", "TEXT DEFAULT ''"),
        ("cvss_vector", "TEXT DEFAULT ''"),
        ("screenshots", "TEXT DEFAULT '[]'"),
        ("report_worthy", "TEXT DEFAULT ''"),
        ("priority", "TEXT DEFAULT ''"),
        ("payout_min", "INTEGER"),
        ("payout_max", "INTEGER"),
        ("payout_currency", "TEXT DEFAULT ''"),
        ("payout_notes", "TEXT DEFAULT ''"),
        ("payout_table", "TEXT DEFAULT '[]'"),
        ("program_type", "TEXT DEFAULT ''"),
        ("asset_scope", "TEXT DEFAULT ''"),
        ("owasp", "TEXT DEFAULT ''"),
        ("last_retest_at", "TEXT DEFAULT ''"),
        ("last_retest_verdict", "TEXT DEFAULT ''"),
        ("retest_count", "INTEGER DEFAULT 0"),
    ],
    "browser_requests": [
        ("host", "TEXT DEFAULT ''"),
        ("request_headers", "TEXT DEFAULT '[]'"),
        ("request_body", "TEXT DEFAULT ''"),
        ("response_headers", "TEXT DEFAULT '[]'"),
        ("duration_ms", "INTEGER DEFAULT 0"),
        ("error", "TEXT DEFAULT ''"),
    ],
}


def _columns(table: str) -> set:
    return {r["name"] for r in _conn.execute(f"PRAGMA table_info({table})")}


def _backup():
    """Copy the database file before changing its structure (nothing to do in memory)."""
    main = next((r["file"] for r in _conn.execute("PRAGMA database_list") if r["name"] == "main"), "")
    if not main:
        return
    # Reserve a private, unique file even if two backups share a timestamp.
    path = Path(main)
    prefix = f"{path.name}.copia-{datetime.now():%Y%m%d-%H%M%S}-"
    fd, target = tempfile.mkstemp(dir=path.parent, prefix=prefix)
    os.close(fd)
    copy = sqlite3.connect(target)
    try:
        _conn.backup(copy)
    finally:
        copy.close()


def init_db():
    _conn.execute("PRAGMA secure_delete = ON")
    with _lock:
        pending = [(table, col, ddl) for table, cols in MIGRATIONS.items()
                   for col, ddl in cols if _columns(table) and col not in _columns(table)]
        # Tables added in v1.3: also a structure change for a database that already exists.
        if pending or (_columns("projects") and not (_columns("accounts") and _columns("browser_sessions"))):
            _backup()
        _conn.executescript(SCHEMA)
        for table, col, ddl in pending:
            _conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")
        # Older captured traffic had no host column: derive it from the URL once.
        for row in _conn.execute(
                "SELECT id, url FROM browser_requests WHERE (host IS NULL OR host = '') AND url != ''").fetchall():
            host = urlsplit(row["url"] or "").netloc
            if host:
                _conn.execute("UPDATE browser_requests SET host = ? WHERE id = ?", (host, row["id"]))
        _conn.commit()
    _seed_demo_project()


def _seed_demo_project():
    """On a fresh database, seed the example project used by the user guide
    (The Hackers Labs — VDP/Secur0). Runs only when there are no projects yet, so
    it never overwrites the user's data."""
    try:
        if query_one("SELECT 1 FROM projects LIMIT 1"):
            return
        seed_file = Path(__file__).resolve().parent / "data" / "demo_project.json"
        if not seed_file.exists():
            return
        data = json.loads(seed_file.read_text(encoding="utf-8"))
        insert("projects", data)
    except Exception:  # noqa: BLE001 — seeding must never block startup
        pass


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_id() -> str:
    return uuid.uuid4().hex[:12]


def execute(sql: str, params=()):
    with _lock:
        cur = _conn.execute(sql, params)
        _conn.commit()
        return cur


def query(sql: str, params=()):
    with _lock:
        cur = _conn.execute(sql, params)
        rows = [dict(r) for r in cur.fetchall()]
    return _unseal_rows(sql, rows)


def query_one(sql: str, params=()):
    rows = query(sql, params)
    return rows[0] if rows else None


def insert(table: str, data: dict) -> dict:
    data = dict(data)
    data.setdefault("id", new_id())
    if table != "kv":
        data.setdefault("created_at", now())
        if table in ("projects", "findings", "hypotheses", "checklists"):
            data["updated_at"] = now()
    for k, v in list(data.items()):
        if isinstance(v, (list, dict)):
            data[k] = json.dumps(v, ensure_ascii=False)
    _seal_fields(table, data)
    cols = ", ".join(data.keys())
    marks = ", ".join("?" for _ in data)
    execute(f"INSERT INTO {table} ({cols}) VALUES ({marks})", tuple(data.values()))
    return get(table, data["id"])


def update(table: str, row_id: str, data: dict):
    data = dict(data)
    if table in ("projects", "findings", "hypotheses", "checklists"):
        data["updated_at"] = now()
    for k, v in list(data.items()):
        if isinstance(v, (list, dict)):
            data[k] = json.dumps(v, ensure_ascii=False)
    _seal_fields(table, data)
    sets = ", ".join(f"{k} = ?" for k in data)
    execute(f"UPDATE {table} SET {sets} WHERE id = ?", (*data.values(), row_id))
    return get(table, row_id)


def get(table: str, row_id: str):
    return query_one(f"SELECT * FROM {table} WHERE id = ?", (row_id,))


def delete(table: str, row_id: str):
    execute(f"DELETE FROM {table} WHERE id = ?", (row_id,))


JSON_FIELDS = {"in_scope", "out_scope", "phases", "reproduction", "checklist", "items",
               "screenshots", "payout_table", "needs", "blocked", "external", "request",
               "request_headers", "response_headers"}

# Sensitive columns encrypted transparently at rest when BUGBOUNTY_KEY_FILE is set.
# db.insert/update seal them and db.get/query unseal them; accounts.password keeps its
# explicit sealing in browser.py, and kv values are sealed by get_setting/set_setting.
SEALED_FIELDS = {
    "finding_evidence": ("url", "request", "response", "output"),
    "findings": ("evidence",),
    "project_sessions": ("cookies", "headers", "cookies_b", "headers_b"),
    "browser_cookies": ("cookies",),
}


def row_out(row):
    """Parse JSON-encoded columns for API responses."""
    if row is None:
        return None
    out = dict(row)
    for f in JSON_FIELDS:
        if f in out and isinstance(out[f], str):
            try:
                out[f] = json.loads(out[f])
            except (ValueError, TypeError):
                pass
    return out


class SettingsLocked(RuntimeError):
    """Settings must not be reset or overwritten when the key is unavailable."""

    MESSAGE = "Ajustes bloqueados. Revisa BUGBOUNTY_KEY_FILE, la clave original y sus permisos."


_ENCRYPTED = "fernet:v1:"
_PLAIN = "plain:v1:"


def _settings_cipher():
    from cryptography.fernet import Fernet

    try:
        path = Path(os.environ["BUGBOUNTY_KEY_FILE"]).expanduser().resolve(strict=True)
        if (not path.is_file() or path.is_relative_to(DATA_DIR.resolve())
                or path.is_relative_to(Path(__file__).resolve().parents[2])):
            raise SettingsLocked
        if os.name == "posix" and path.stat().st_mode & 0o077:
            raise SettingsLocked
        return Fernet(path.read_bytes().strip())
    except (OSError, KeyError, ValueError) as exc:
        raise SettingsLocked from exc


def sealing() -> bool:
    """Whether private values are encrypted when saved (BUGBOUNTY_KEY_FILE is set)."""
    return "BUGBOUNTY_KEY_FILE" in os.environ


def seal(text: str) -> str:
    """Encrypt a private value with the external key, if one is configured. Empty stays empty.

    Without a key, a value that happens to start like a sealed one is marked as plain text,
    so unseal() never mistakes it for an encrypted one.
    """
    if not text:
        return text
    if sealing():
        return _ENCRYPTED + _settings_cipher().encrypt(text.encode()).decode()
    return _PLAIN + text if text.startswith(("fernet:", "plain:")) else text


def unseal(text: str) -> str:
    """The plain value. Raises SettingsLocked when it is encrypted and the key is missing or wrong."""
    if (text or "").startswith(_PLAIN):
        return text[len(_PLAIN):]
    if not (text or "").startswith(_ENCRYPTED):
        return text
    from cryptography.fernet import InvalidToken

    try:
        return _settings_cipher().decrypt(text[len(_ENCRYPTED):].encode()).decode()
    except (InvalidToken, ValueError) as exc:
        raise SettingsLocked from exc


def get_setting(key: str, default=None):
    row = query_one("SELECT value FROM kv WHERE key = ?", (key,))
    if row is None:
        return default
    try:
        return json.loads(unseal(row["value"]))
    except (ValueError, TypeError):
        return default


def set_setting(key: str, value):
    stored = seal(json.dumps(value, ensure_ascii=False))
    execute(
        "INSERT INTO kv (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, stored),
    )


def _table_columns(conn, table: str) -> set:
    try:
        return {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
    except sqlite3.DatabaseError:
        return set()


def _seal_file(conn) -> int:
    """Encrypt the plain secrets of one database (settings, accounts, evidence, sessions...).

    Returns how many records changed. Missing tables/columns in old backups are skipped.
    """
    changed = 0
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    if "kv" in tables:
        rows = conn.execute("SELECT key, value FROM kv WHERE value IS NOT NULL AND value != ''").fetchall()
        for key, value in rows:
            if not str(value).startswith(_ENCRYPTED):
                conn.execute("UPDATE kv SET value = ? WHERE key = ?", (seal(unseal(value)), key))
                changed += 1
    if "accounts" in tables:
        rows = conn.execute("SELECT id, password FROM accounts "
                            "WHERE password != '' AND password NOT LIKE 'fernet:%'").fetchall()
        for account_id, password in rows:
            conn.execute("UPDATE accounts SET password = ? WHERE id = ?", (seal(unseal(password)), account_id))
        changed += len(rows)
    for table, fields in SEALED_FIELDS.items():
        if table not in tables:
            continue
        columns = _table_columns(conn, table)
        present = [f for f in fields if f in columns]
        if not present or "id" not in columns:
            continue
        rows = conn.execute(f"SELECT id, {', '.join(present)} FROM {table}").fetchall()
        for row in rows:
            updates = {}
            for idx, field in enumerate(present, start=1):
                value = row[idx]
                if isinstance(value, str) and value and not value.startswith(_ENCRYPTED):
                    updates[field] = seal(unseal(value))
            if updates:
                sets = ", ".join(f"{k} = ?" for k in updates)
                conn.execute(f"UPDATE {table} SET {sets} WHERE id = ?", (*updates.values(), row[0]))
                changed += 1
    if changed:
        conn.commit()
        conn.execute("VACUUM")  # rewrite the file so no old plain copy is left in it
    return changed


def seal_existing() -> dict:
    """With BUGBOUNTY_KEY_FILE set, encrypt secrets saved before: in app.db and in its backups.

    Raises SettingsLocked when the key is unusable. Unreadable backup files are left alone.
    """
    if not sealing():
        return {"database": 0, "copies": 0}
    _settings_cipher()  # fail early, before touching anything, if the key is unusable
    with _lock:
        _conn.execute("PRAGMA secure_delete = ON")
        database = _seal_file(_conn)
    copies = 0
    main = next((r["file"] for r in _conn.execute("PRAGMA database_list") if r["name"] == "main"), "")
    if main:
        for path in sorted(Path(main).parent.glob(f"{Path(main).name}.copia-*")):
            try:
                with closing(sqlite3.connect(path)) as copy:
                    copy.execute("PRAGMA secure_delete = ON")
                    copies += bool(_seal_file(copy))
            except sqlite3.DatabaseError:
                continue
    return {"database": database, "copies": copies}


def _seal_fields(table: str, data: dict) -> dict:
    """Encrypt the sensitive columns of a row before writing it (no-op without a key)."""
    fields = SEALED_FIELDS.get(table)
    if not fields:
        return data
    for key in fields:
        value = data.get(key)
        if isinstance(value, (list, dict)):
            value = data[key] = json.dumps(value, ensure_ascii=False)
        if isinstance(value, str) and value:
            data[key] = seal(value)
    return data


def _unseal_rows(sql: str, rows: list) -> list:
    """Decrypt sealed columns returned by a query, based on the tables it reads."""
    if not rows:
        return rows
    tables = {t.lower() for t in re.findall(r"\b(?:FROM|JOIN)\s+([A-Za-z_][A-Za-z0-9_]*)", sql, re.I)}
    columns = {col for table in tables for col in SEALED_FIELDS.get(table, ())}
    if not columns:
        return rows
    for row in rows:
        for key in columns & row.keys():
            value = row[key]
            if isinstance(value, str) and value:
                row[key] = unseal(value)
    return rows


def log_exploration(project_id: str, action: str, status: str = "", detail: str = "",
                    finding_id: str = "", hypothesis_id: str = ""):
    """Registra un evento en la bitácora de exploración (auditoría/cobertura)."""
    try:
        return insert("exploration_log", {
            "project_id": project_id, "finding_id": finding_id,
            "hypothesis_id": hypothesis_id, "action": action,
            "status": status, "detail": (detail or "")[:1000],
        })
    except Exception:  # noqa: BLE001
        return None
