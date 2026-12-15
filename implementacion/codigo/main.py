"""
API Backend de Ingestión y Servidor del Dashboard de Supervisión
Tracking and Analyzing Remote Desktop Connection Logs using RustDesk
Linux Debian 12 / FastAPI
"""

import os
import re
import io
import csv
import html
import time
import uuid
import queue
import hashlib
import sqlite3
import shutil
import json
import secrets
import threading
import urllib.request
from contextlib import asynccontextmanager
from datetime import datetime, timezone, timedelta
from typing import Optional, List

from fastapi import FastAPI, Header, HTTPException, UploadFile, File, Form, Depends, Request
from fastapi.responses import HTMLResponse, FileResponse, Response
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel, Field

try:
    from argon2 import PasswordHasher as _Argon2Hasher
    from argon2.exceptions import VerifyMismatchError as _Argon2Mismatch
    _ARGON2 = _Argon2Hasher()
except ImportError:
    _ARGON2 = None
    _Argon2Mismatch = Exception

# Carga automática de server/.env al ejecutar fuera de Docker (desactivable con DISABLE_DOTENV=1)
if os.getenv("DISABLE_DOTENV") != "1":
    _env_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    if os.path.isfile(_env_file):
        with open(_env_file, "r", encoding="utf-8") as _ef:
            for _raw in _ef:
                _line = _raw.strip()
                if not _line or _line.startswith("#") or "=" not in _line:
                    continue
                _k, _v = _line.split("=", 1)
                os.environ.setdefault(_k.strip(), _v.strip().strip('"').strip("'"))

# Inicialización de directorios
DATA_DIR = os.getenv("DATA_DIR", "./data")
SCREENSHOTS_DIR = os.getenv("SCREENSHOTS_DIR", "./screenshots")
DB_PATH = os.path.join(DATA_DIR, "telemetry_audit.db")

os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(SCREENSHOTS_DIR, exist_ok=True)

EXPECTED_TOKEN = os.getenv("API_TOKEN", "SECRET_TOKEN_UPT_2026")

# ----------------------------------------------------------------------
# 0. Hashing de contraseñas (Argon2id - RFC 9106) y roles RBAC
# ----------------------------------------------------------------------
def hash_password(value: str) -> str:
    """Devuelve un hash Argon2id (o conserva el valor si ya viene hasheado)."""
    if value.startswith("$argon2id$") or value.startswith("scrypt$"):
        return value
    if _ARGON2 is not None:
        return _ARGON2.hash(value)
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(value.encode("utf-8"), salt=salt, n=16384, r=8, p=1)
    return f"scrypt${salt.hex()}${dk.hex()}"


def verify_password(plain: str, stored_hash: str) -> bool:
    if not stored_hash:
        return False
    if stored_hash.startswith("$argon2id$") and _ARGON2 is not None:
        try:
            return _ARGON2.verify(stored_hash, plain)
        except (_Argon2Mismatch, Exception):
            return False
    if stored_hash.startswith("scrypt$"):
        try:
            _, salt_hex, dk_hex = stored_hash.split("$", 2)
            dk = hashlib.scrypt(plain.encode("utf-8"), salt=bytes.fromhex(salt_hex), n=16384, r=8, p=1)
            return secrets.compare_digest(dk.hex(), dk_hex)
        except Exception:
            return False
    return False


# Credenciales RBAC del Dashboard. Si DASHBOARD_PASSWORD no se define, se genera
# una contraseña aleatoria temporal en cada arranque.
DASHBOARD_USER = os.getenv("DASHBOARD_USER", "supervisor")
DASHBOARD_PASSWORD = os.getenv("DASHBOARD_PASSWORD", "")
if not DASHBOARD_PASSWORD:
    DASHBOARD_PASSWORD = secrets.token_urlsafe(12)
    print(
        f"[AVISO] DASHBOARD_PASSWORD no definido. Contraseña temporal del usuario "
        f"'{DASHBOARD_USER}': {DASHBOARD_PASSWORD}",
        flush=True,
    )

ADMIN_USER = os.getenv("ADMIN_USER", "admin")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")
AUDITOR_USER = os.getenv("AUDITOR_USER", "auditor")
AUDITOR_PASSWORD = os.getenv("AUDITOR_PASSWORD", "")

# Matriz RBAC: principio de menor privilegio (el admin técnico NO ve ni pide capturas)
ROLE_PERMISSIONS = {
    "supervisor": {"view_dashboard", "request_screenshot", "view_screenshots", "verify_audit", "export", "test_telegram"},
    "admin": {"view_dashboard", "verify_audit", "export", "test_telegram"},
    "auditor": {"view_dashboard", "view_screenshots", "verify_audit", "export"},
}

USERS_DB = {
    DASHBOARD_USER: {"role": "supervisor", "hash": hash_password(DASHBOARD_PASSWORD)},
}
if ADMIN_PASSWORD and ADMIN_USER not in USERS_DB:
    USERS_DB[ADMIN_USER] = {"role": "admin", "hash": hash_password(ADMIN_PASSWORD)}
if AUDITOR_PASSWORD and AUDITOR_USER not in USERS_DB:
    USERS_DB[AUDITOR_USER] = {"role": "auditor", "hash": hash_password(AUDITOR_PASSWORD)}

# Protección contra fuerza bruta (bloqueo tras N intentos fallidos)
MAX_LOGIN_ATTEMPTS = int(os.getenv("MAX_LOGIN_ATTEMPTS", "5"))
LOCKOUT_SECONDS = int(os.getenv("LOCKOUT_SECONDS", "300"))
_AUTH_LOCK = threading.Lock()
_AUTH_FAILURES: dict = {}  # key -> [failed_count, locked_until_ts]

# Identificadores permitidos: solo letras, dígitos, guion y guion bajo.
# Evita path traversal al construir nombres de archivo con el client_id.
CLIENT_ID_PATTERN = r"^[A-Za-z0-9_-]{1,64}$"
CLIENT_ID_RE = re.compile(CLIENT_ID_PATTERN)
SCREENSHOT_FILENAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}\.jpg$")
MIN_REASON_LENGTH = 10
GENESIS_HASH = "0" * 64

# Estado de las estaciones y alertas
OFFLINE_AFTER_SECONDS = int(os.getenv("OFFLINE_AFTER_SECONDS", "60"))   # sin reportes -> "Sin señal"
IDLE_ALERT_SECONDS = int(os.getenv("IDLE_ALERT_SECONDS", "600"))        # inactividad en sesión remota
DISPLAY_UTC_OFFSET = float(os.getenv("DISPLAY_UTC_OFFSET", "-5"))       # hora de Perú (UTC-5, sin horario de verano)

# Telegram (opcional): si falta alguno de los dos valores, no se envía nada.
# Solo se envían metadatos (estación, evento, hora): nunca capturas ni títulos de ventana.
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()

# Serializa los cambios de estado (ingesta y vigilante de "Sin señal" corren en hilos distintos)
STATE_LOCK = threading.Lock()

basic_auth = HTTPBasic(realm="RustDesk Audit Dashboard")

# ----------------------------------------------------------------------
# 1. Base de Datos SQLite (modo WAL + bitácora encadenada SHA-256)
# ----------------------------------------------------------------------
def get_db(row_factory: bool = False) -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=15.0)
    conn.execute("PRAGMA busy_timeout=15000")
    if row_factory:
        conn.row_factory = sqlite3.Row
    return conn


def _ensure_column(cursor, table: str, column: str, col_type: str):
    """Agrega una columna si no existe (migración de bases de datos antiguas)."""
    cursor.execute(f"PRAGMA table_info({table})")
    if column not in [row[1] for row in cursor.fetchall()]:
        cursor.execute(f"ALTER TABLE {table} ADD COLUMN {column} {col_type}")


def init_db():
    conn = get_db()
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    cursor = conn.cursor()

    # Telemetría continua
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS telemetry_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        client_id TEXT NOT NULL,
        student_name TEXT,
        hostname TEXT,
        timestamp_utc TEXT,
        idle_seconds REAL,
        is_idle INTEGER,
        foreground_window TEXT,
        cpu_percent REAL,
        ram_percent REAL,
        is_remote_active INTEGER,
        remote_id TEXT,
        sysmon_json TEXT
    )
    """)

    # Capturas de pantalla registradas (con hash SHA-256 para integridad de evidencia)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS screenshots (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        client_id TEXT NOT NULL,
        filename TEXT NOT NULL,
        timestamp_utc TEXT,
        trigger_mode TEXT,
        window_title TEXT
    )
    """)
    _ensure_column(cursor, "screenshots", "reason", "TEXT")
    _ensure_column(cursor, "screenshots", "requested_by", "TEXT")
    _ensure_column(cursor, "screenshots", "sha256", "TEXT")

    # Órdenes pendientes (captura bajo demanda con motivo obligatorio)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS pending_commands (
        client_id TEXT PRIMARY KEY,
        request_screenshot INTEGER DEFAULT 0
    )
    """)
    _ensure_column(cursor, "pending_commands", "reason", "TEXT")
    _ensure_column(cursor, "pending_commands", "requested_by", "TEXT")
    _ensure_column(cursor, "pending_commands", "requested_at", "TEXT")

    # Sesiones remotas de RustDesk: S_k = <HostID, t_inicio, t_fin>
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS remote_sessions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        client_id TEXT NOT NULL,
        started_at TEXT NOT NULL,
        ended_at TEXT,
        last_event_at TEXT,
        end_reason TEXT,
        max_idle_seconds REAL DEFAULT 0,
        samples INTEGER DEFAULT 0,
        sysmon_count INTEGER DEFAULT 0
    )
    """)
    _ensure_column(cursor, "remote_sessions", "remote_id", "TEXT")

    # Último estado conocido de cada estación (para "Sin señal" y transiciones)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS client_state (
        client_id TEXT PRIMARY KEY,
        student_name TEXT,
        last_seen_server TEXT,
        last_payload_ts TEXT,
        open_session_id INTEGER,
        offline_alerted INTEGER DEFAULT 0,
        idle_alerted INTEGER DEFAULT 0
    )
    """)

    # Bitácora forense encadenada con SHA-256 (Lone & Mir, 2019)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp_utc TEXT NOT NULL,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        target TEXT NOT NULL,
        detail TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        entry_hash TEXT NOT NULL
    )
    """)

    # Correlación: cada registro de telemetría queda vinculado a su sesión remota
    _ensure_column(cursor, "telemetry_logs", "session_id", "INTEGER")

    cursor.execute("CREATE INDEX IF NOT EXISTS idx_telemetry_client ON telemetry_logs(client_id, id)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_telemetry_session ON telemetry_logs(session_id)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_sessions_client ON remote_sessions(client_id, id)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log(action, id)")

    conn.commit()
    conn.close()

init_db()


def compute_audit_hash(prev_hash: str, ts: str, actor: str, action: str, target: str, detail: str) -> str:
    # Serialización JSON (no concatenación con "|"): un separador dentro de un campo no
    # permite mover texto entre columnas sin cambiar el hash.
    raw = json.dumps([prev_hash, ts, actor, action, target, detail], ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def append_audit(cursor, actor: str, action: str, target: str, detail: str, ts: Optional[str] = None) -> str:
    """Inserta un registro en la bitácora encadenada SHA-256 usando el cursor activo."""
    ts = ts or datetime.now(timezone.utc).isoformat()
    cursor.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1")
    row = cursor.fetchone()
    prev_hash = row[0] if row else GENESIS_HASH
    entry_hash = compute_audit_hash(prev_hash, ts, actor, action, target, detail)
    cursor.execute(
        """INSERT INTO audit_log (timestamp_utc, actor, action, target, detail, prev_hash, entry_hash)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (ts, actor, action, target, detail, prev_hash, entry_hash),
    )
    return entry_hash


def log_audit_event(actor: str, action: str, target: str, detail: str, ts: Optional[str] = None) -> str:
    """Registra un evento encadenado bajo STATE_LOCK en su propia transacción."""
    with STATE_LOCK:
        conn = get_db()
        cursor = conn.cursor()
        entry_hash = append_audit(cursor, actor, action, target, detail, ts=ts)
        conn.commit()
        conn.close()
        return entry_hash


def verify_audit_chain() -> dict:
    """Recorre toda la bitácora verificando el encadenamiento SHA-256 fila por fila."""
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT id, timestamp_utc, actor, action, target, detail, prev_hash, entry_hash FROM audit_log ORDER BY id ASC"
    )
    rows = cursor.fetchall()
    conn.close()

    expected_prev = GENESIS_HASH
    for row_id, ts, actor, action, target, detail, prev_hash, entry_hash in rows:
        if prev_hash != expected_prev:
            return {
                "valid": False,
                "total_entries": len(rows),
                "broken_at_id": row_id,
                "reason": "prev_hash no coincide con la entrada anterior (posible borrado o reordenamiento).",
                "head_hash": expected_prev,
                "checked_at": utcnow().isoformat(),
            }
        expected_hash = compute_audit_hash(prev_hash, ts, actor, action, target, detail)
        if not secrets.compare_digest(entry_hash, expected_hash):
            return {
                "valid": False,
                "total_entries": len(rows),
                "broken_at_id": row_id,
                "reason": "entry_hash inválido (contenido de la fila alterado tras su registro).",
                "head_hash": entry_hash,
                "checked_at": utcnow().isoformat(),
            }
        expected_prev = entry_hash

    return {
        "valid": True,
        "total_entries": len(rows),
        "broken_at_id": None,
        "reason": None,
        "head_hash": expected_prev,
        "checked_at": utcnow().isoformat(),
    }


def file_sha256(path: str) -> Optional[str]:
    if not os.path.isfile(path):
        return None
    h_obj = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h_obj.update(chunk)
    return h_obj.hexdigest()

# ----------------------------------------------------------------------
# 1b. Utilidades de tiempo
# ----------------------------------------------------------------------
def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def parse_ts(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def fmt_local(dt: Optional[datetime], with_date: bool = False) -> str:
    if not dt:
        return "—"
    local = dt + timedelta(hours=DISPLAY_UTC_OFFSET)
    return local.strftime("%d/%m %H:%M" if with_date else "%H:%M:%S")


def fmt_duration(seconds: float) -> str:
    seconds = max(0, int(seconds))
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    if h:
        return f"{h} h {m:02d} min"
    if m:
        return f"{m} min {s:02d} s"
    return f"{s} s"


def client_status(last_seen: Optional[datetime], is_remote: bool, is_idle: bool, now: datetime) -> str:
    if not last_seen or (now - last_seen).total_seconds() > OFFLINE_AFTER_SECONDS:
        return "offline"
    if is_remote:
        return "remote"
    if is_idle:
        return "idle"
    return "online"


STATUS_LABELS = {
    "offline": "🔴 Sin señal",
    "remote": "🟠 En sesión remota",
    "idle": "⏸️ Inactiva",
    "online": "🟢 En línea",
}

# ----------------------------------------------------------------------
# 1c. Notificaciones de Telegram
# ----------------------------------------------------------------------
_telegram_queue: "queue.Queue[str]" = queue.Queue(maxsize=200)


def telegram_enabled() -> bool:
    return bool(TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID)


def _telegram_api(method: str, payload: dict, timeout: float = 10) -> dict:
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/{method}",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def notify(text: str):
    """Encola un mensaje para Telegram (no bloquea la API). Sin configuración, no hace nada."""
    if not telegram_enabled():
        return
    try:
        _telegram_queue.put_nowait(text)
    except queue.Full:
        print("[TELEGRAM] Cola llena: mensaje descartado.", flush=True)


def _telegram_sender_loop():
    while True:
        text = _telegram_queue.get()
        try:
            _telegram_api("sendMessage", {
                "chat_id": TELEGRAM_CHAT_ID,
                "text": text,
                "parse_mode": "HTML",
                "disable_web_page_preview": True,
            })
        except Exception as e:  # La red o Telegram pueden fallar: se registra y se sigue
            print(f"[TELEGRAM] Error enviando mensaje: {e}", flush=True)
        time.sleep(1.1)  # Límite de Telegram: ~1 mensaje por segundo por chat


def _telegram_poll_loop():
    """Atiende los comandos /estado, /sesiones y /ayuda, solo desde el chat autorizado."""
    offset = None
    while True:
        try:
            res = _telegram_api("getUpdates", {"timeout": 25, "offset": offset, "allowed_updates": ["message"]}, timeout=35)
            for update in res.get("result", []):
                offset = update["update_id"] + 1
                msg = update.get("message") or {}
                if str(msg.get("chat", {}).get("id")) != TELEGRAM_CHAT_ID:
                    continue  # Ignora cualquier otro chat
                reply = handle_command(msg.get("text", ""))
                if reply:
                    notify(reply)
        except Exception as e:
            print(f"[TELEGRAM] Error leyendo comandos: {e}", flush=True)
            time.sleep(5)


def h(value) -> str:
    """Escapa texto para mensajes HTML de Telegram."""
    return html.escape(str(value), quote=False)

# ----------------------------------------------------------------------
# 1d. Sesiones remotas, correlación y estado de las estaciones
# ----------------------------------------------------------------------
def close_session(cursor, session_id: int, end_ts: datetime, reason: str) -> float:
    cursor.execute("SELECT started_at FROM remote_sessions WHERE id = ?", (session_id,))
    row = cursor.fetchone()
    start = parse_ts(row[0]) if row else None
    if start and end_ts < start:
        end_ts = start
    cursor.execute(
        "UPDATE remote_sessions SET ended_at = ?, end_reason = ? WHERE id = ? AND ended_at IS NULL",
        (end_ts.isoformat(), reason, session_id),
    )
    return (end_ts - start).total_seconds() if start else 0.0


_RD_WIN_PEER_RE = re.compile(r"^\s*(\d{8,11})\s*-\s*(?:Remote Desktop\s*-\s*)?RustDesk\b", re.IGNORECASE)


def _effective_remote_id(p: "TelemetryPayload") -> str:
    rid = (p.rustdesk_session.remote_id or "").strip()
    if rid and rid != "N/A":
        return rid
    if p.rustdesk_session.is_remote_active and p.foreground_window:
        m = _RD_WIN_PEER_RE.match(p.foreground_window)
        if m:
            return m.group(1)
    return "N/A"


def update_client_state(cursor, p: "TelemetryPayload", now: datetime) -> Optional[int]:
    """
    Aplica la telemetría recibida al estado de la estación: abre o cierra la sesión
    remota, detecta inactividad prolongada dentro de la sesión y avisa por Telegram.
    Devuelve el id de la sesión a la que pertenece este registro (correlación).
    """
    cid = p.client_id
    ts = parse_ts(p.timestamp_utc) or now
    delayed = (now - ts).total_seconds() > 120   # dato que llegó tarde desde el búfer offline
    tag = " <i>(dato diferido)</i>" if delayed else ""

    cursor.execute(
        "SELECT open_session_id, offline_alerted, idle_alerted FROM client_state WHERE client_id = ?",
        (cid,),
    )
    row = cursor.fetchone()
    if row is None:
        cursor.execute("INSERT INTO client_state (client_id, student_name) VALUES (?, ?)", (cid, p.student_name))
        open_id, offline_alerted, idle_alerted = None, 0, 0
        notify(f"🟢 <b>{h(cid)}</b> se conectó por primera vez ({fmt_local(now)}).")
    else:
        open_id, offline_alerted, idle_alerted = row

    if offline_alerted:
        notify(f"🟢 <b>{h(cid)}</b> volvió a reportar ({fmt_local(now)}).")
        offline_alerted = 0

    remote = p.rustdesk_session.is_remote_active
    eff_rid = _effective_remote_id(p) if remote else "N/A"
    p.rustdesk_session.remote_id = eff_rid
    if remote and not open_id:
        cursor.execute(
            "INSERT INTO remote_sessions (client_id, started_at, last_event_at, remote_id) VALUES (?, ?, ?, ?)",
            (cid, ts.isoformat(), ts.isoformat(), eff_rid),
        )
        open_id = cursor.lastrowid
        idle_alerted = 0
        append_audit(
            cursor,
            actor="agent",
            action="session_started",
            target=cid,
            detail=f"session_id={open_id}; remote_id={eff_rid}",
            ts=ts.isoformat(),
        )
        peer_tag = f" (Peer ID: <code>{h(eff_rid)}</code>)" if eff_rid != "N/A" else ""
        notify(f"🟠 <b>{h(cid)}</b> inició una sesión remota de RustDesk{peer_tag} a las {fmt_local(ts)}.{tag}")
    elif not remote and open_id:
        duration = close_session(cursor, open_id, ts, "fin de sesión")
        append_audit(
            cursor,
            actor="agent",
            action="session_ended",
            target=cid,
            detail=f"session_id={open_id}; duration_s={round(duration)}; reason=fin de sesión",
            ts=ts.isoformat(),
        )
        notify(f"⚪ <b>{h(cid)}</b> terminó la sesión remota a las {fmt_local(ts)} (duración: {fmt_duration(duration)}).{tag}")
        open_id = None

    session_id = open_id if remote else None
    if session_id:
        cursor.execute(
            """UPDATE remote_sessions
               SET last_event_at = ?, max_idle_seconds = MAX(max_idle_seconds, ?),
                   samples = samples + 1, sysmon_count = sysmon_count + ?,
                   remote_id = CASE WHEN (remote_id IS NULL OR remote_id = '' OR remote_id = 'N/A') AND ? != 'N/A' THEN ? ELSE remote_id END
               WHERE id = ?""",
            (ts.isoformat(), p.idle_seconds, len(p.sysmon_events or []), eff_rid, eff_rid, session_id),
        )
        if p.idle_seconds >= IDLE_ALERT_SECONDS and not idle_alerted:
            notify(
                f"⏸️ <b>{h(cid)}</b> lleva {fmt_duration(p.idle_seconds)} sin usar teclado ni mouse "
                f"durante una sesión remota.{tag}"
            )
            idle_alerted = 1
        elif p.idle_seconds < IDLE_ALERT_SECONDS:
            idle_alerted = 0

    cursor.execute(
        """UPDATE client_state SET student_name = ?, last_seen_server = ?, last_payload_ts = ?,
               open_session_id = ?, offline_alerted = ?, idle_alerted = ?
           WHERE client_id = ?""",
        (p.student_name, now.isoformat(), ts.isoformat(), open_id, offline_alerted, idle_alerted, cid),
    )
    return session_id


def check_offline_clients(now: Optional[datetime] = None) -> List[str]:
    """Marca como "Sin señal" las estaciones que dejaron de reportar y cierra sus sesiones abiertas."""
    now = now or utcnow()
    flagged = []
    with STATE_LOCK:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute(
            "SELECT client_id, last_seen_server, last_payload_ts, open_session_id FROM client_state WHERE offline_alerted = 0"
        )
        for cid, last_seen, last_payload, open_id in cursor.fetchall():
            seen = parse_ts(last_seen)
            if seen and (now - seen).total_seconds() <= OFFLINE_AFTER_SECONDS:
                continue
            msg = f"🔴 <b>{h(cid)}</b> sin señal: último reporte a las {fmt_local(seen)}."
            if open_id:
                duration = close_session(cursor, open_id, parse_ts(last_payload) or seen or now, "pérdida de señal")
                append_audit(
                    cursor,
                    actor="system",
                    action="session_ended",
                    target=cid,
                    detail=f"session_id={open_id}; duration_s={round(duration)}; reason=pérdida de señal",
                    ts=now.isoformat(),
                )
                msg += " La sesión remota abierta se cerró por pérdida de señal."
            append_audit(
                cursor,
                actor="system",
                action="client_offline",
                target=cid,
                detail=f"last_seen={last_seen or 'unknown'}",
                ts=now.isoformat(),
            )
            cursor.execute(
                "UPDATE client_state SET offline_alerted = 1, open_session_id = NULL WHERE client_id = ?",
                (cid,),
            )
            flagged.append(cid)
            notify(msg)
        conn.commit()
        conn.close()
    return flagged


def _offline_watch_loop():
    while True:
        time.sleep(15)
        try:
            check_offline_clients()
        except Exception as e:
            print(f"[MONITOR] Error revisando estaciones: {e}", flush=True)


def build_status_text(now: Optional[datetime] = None) -> str:
    now = now or utcnow()
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
    SELECT s.client_id, s.last_seen_server, t.is_remote_active, t.is_idle, t.idle_seconds, r.started_at
    FROM client_state s
    LEFT JOIN telemetry_logs t ON t.id = (SELECT MAX(id) FROM telemetry_logs WHERE client_id = s.client_id)
    LEFT JOIN remote_sessions r ON r.id = s.open_session_id
    ORDER BY s.client_id
    """)
    rows = cursor.fetchall()
    conn.close()
    if not rows:
        return "📋 Todavía no hay estaciones registradas."
    lines = [f"📋 <b>Estado de las estaciones</b> ({fmt_local(now)})", ""]
    for cid, last_seen, remote, idle, idle_s, started in rows:
        seen = parse_ts(last_seen)
        st = client_status(seen, bool(remote), bool(idle), now)
        extra = ""
        if st == "offline":
            extra = f" — último reporte {fmt_local(seen, with_date=True)}"
        elif st == "remote" and started:
            extra = f" — desde {fmt_local(parse_ts(started))}"
        elif st == "idle":
            extra = f" — {fmt_duration(idle_s or 0)} sin actividad"
        lines.append(f"{STATUS_LABELS[st]}  <b>{h(cid)}</b>{extra}")
    return "\n".join(lines)


def build_sessions_text(limit: int = 10) -> str:
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT client_id, started_at, ended_at, last_event_at, end_reason FROM remote_sessions ORDER BY id DESC LIMIT ?",
        (limit,),
    )
    rows = cursor.fetchall()
    conn.close()
    if not rows:
        return "🖥️ No hay sesiones remotas registradas."
    lines = [f"🖥️ <b>Últimas {len(rows)} sesiones remotas</b>", ""]
    for cid, started, ended, last_event, reason in rows:
        s, e = parse_ts(started), parse_ts(ended)
        if e:
            dur = fmt_duration((e - s).total_seconds())
            tail = f"{fmt_local(e)} ({dur})" + (" ⚠️ sin señal" if reason == "pérdida de señal" else "")
        else:
            dur = fmt_duration((parse_ts(last_event) - s).total_seconds()) if last_event else "—"
            tail = f"en curso ({dur})"
        lines.append(f"<b>{h(cid)}</b>: {fmt_local(s, with_date=True)} → {tail}")
    return "\n".join(lines)


HELP_TEXT = (
    "🤖 <b>Bot de supervisión RustDesk</b>\n\n"
    "/estado — estado actual de las estaciones\n"
    "/sesiones — últimas sesiones remotas\n"
    "/ayuda — esta ayuda\n\n"
    "Recibirás avisos cuando una estación inicie o termine una sesión remota, "
    "quede sin señal, permanezca inactiva durante una sesión o cuando se pida una captura."
)


def handle_command(text: str) -> Optional[str]:
    text = (text or "").strip()
    if not text.startswith("/"):
        return None
    cmd = text.split()[0].split("@")[0].lower()
    if cmd in ("/start", "/ayuda", "/help"):
        return HELP_TEXT
    if cmd == "/estado":
        return build_status_text()
    if cmd == "/sesiones":
        return build_sessions_text()
    return "Comando no reconocido. Usa /ayuda para ver los comandos disponibles."


@asynccontextmanager
async def lifespan(_app):
    threading.Thread(target=_offline_watch_loop, name="offline-watch", daemon=True).start()
    if telegram_enabled():
        threading.Thread(target=_telegram_sender_loop, name="telegram-sender", daemon=True).start()
        threading.Thread(target=_telegram_poll_loop, name="telegram-poll", daemon=True).start()
        print("[TELEGRAM] Alertas y comandos activados.", flush=True)
    else:
        print("[TELEGRAM] Desactivado (faltan TELEGRAM_BOT_TOKEN o TELEGRAM_CHAT_ID).", flush=True)
    yield


app = FastAPI(title="RustDesk Telemetry & Audit API", version="1.3.0", lifespan=lifespan)

# ----------------------------------------------------------------------
# 2. Esquemas Pydantic y Seguridad (Argon2id + RBAC + Bloqueo fuerza bruta)
# ----------------------------------------------------------------------
class DashboardUser(BaseModel):
    username: str
    role: str


class RustDeskSession(BaseModel):
    is_remote_active: bool
    remote_id: Optional[str] = "N/A"
    last_log_entry: Optional[str] = ""

class SysmonEvent(BaseModel):
    event_id: Optional[int] = None
    time: Optional[str] = None
    summary: Optional[str] = None

class TelemetryPayload(BaseModel):
    client_id: str = Field(..., pattern=CLIENT_ID_PATTERN)
    student_name: str
    hostname: str
    timestamp_utc: str
    idle_seconds: float
    is_idle: bool
    foreground_window: str
    cpu_percent: float
    ram_percent: float
    rustdesk_session: RustDeskSession
    sysmon_events: Optional[List[SysmonEvent]] = []

class ScreenshotRequest(BaseModel):
    reason: str = Field(..., min_length=MIN_REASON_LENGTH, max_length=300)


def verify_token(authorization: Optional[str] = Header(None)):
    """Autenticación de los agentes Windows (Bearer Token)."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Token de autorización faltante.")
    token = authorization.split(" ", 1)[1]
    if not secrets.compare_digest(token.encode(), EXPECTED_TOKEN.encode()):
        raise HTTPException(status_code=403, detail="Token no autorizado.")
    return token


def verify_dashboard(request: Request, credentials: HTTPBasicCredentials = Depends(basic_auth)) -> DashboardUser:
    """
    Autenticación del Dashboard (HTTP Basic + Argon2id + RBAC + bloqueo tras N intentos fallidos).
    """
    client_ip = request.client.host if request.client else "unknown"
    fail_key = f"{credentials.username}|{client_ip}"
    now_epoch = time.time()

    with _AUTH_LOCK:
        entry = _AUTH_FAILURES.get(fail_key)
        if entry and now_epoch < entry[1]:
            remaining = max(1, int(entry[1] - now_epoch))
            raise HTTPException(
                status_code=429,
                detail=f"Cuenta bloqueada temporalmente por intentos fallidos. Reintente en {remaining} s.",
                headers={"Retry-After": str(remaining)},
            )

    user_rec = USERS_DB.get(credentials.username)
    ok = bool(user_rec and verify_password(credentials.password, user_rec["hash"]))
    if not ok:
        locked_now = False
        with _AUTH_LOCK:
            count, _ = _AUTH_FAILURES.get(fail_key, (0, 0.0))
            count += 1
            if count >= MAX_LOGIN_ATTEMPTS:
                _AUTH_FAILURES[fail_key] = (count, now_epoch + LOCKOUT_SECONDS)
                locked_now = True
            else:
                _AUTH_FAILURES[fail_key] = (count, 0.0)
        if locked_now:
            log_audit_event(
                actor=credentials.username or "unknown",
                action="auth_lockout",
                target="dashboard",
                detail=f"ip={client_ip}; attempts={MAX_LOGIN_ATTEMPTS}; lockout_s={LOCKOUT_SECONDS}",
            )
            raise HTTPException(
                status_code=429,
                detail=f"Cuenta bloqueada temporalmente tras {MAX_LOGIN_ATTEMPTS} intentos fallidos.",
                headers={"Retry-After": str(LOCKOUT_SECONDS)},
            )
        raise HTTPException(
            status_code=401,
            detail="Credenciales inválidas.",
            headers={"WWW-Authenticate": 'Basic realm="RustDesk Audit Dashboard"'},
        )

    with _AUTH_LOCK:
        _AUTH_FAILURES.pop(fail_key, None)

    return DashboardUser(username=credentials.username, role=user_rec["role"])


def require_permission(permission: str):
    """Dependencia RBAC: valida que el rol autenticado tenga el permiso requerido."""
    def _checker(user: DashboardUser = Depends(verify_dashboard)) -> DashboardUser:
        if permission not in ROLE_PERMISSIONS.get(user.role, set()):
            raise HTTPException(
                status_code=403,
                detail=f"El rol '{user.role}' no tiene permiso para '{permission}' (principio de menor privilegio).",
            )
        return user
    return _checker


def validate_client_id(client_id: str) -> str:
    if not CLIENT_ID_RE.match(client_id or ""):
        raise HTTPException(status_code=400, detail="client_id inválido.")
    return client_id

# ----------------------------------------------------------------------
# 3. Endpoints de Ingestión (agentes Windows)
# ----------------------------------------------------------------------
@app.post("/api/v1/telemetry")
def receive_telemetry(payload: TelemetryPayload, token: str = Depends(verify_token)):
    with STATE_LOCK:
        return _store_telemetry(payload)


def _store_telemetry(payload: TelemetryPayload) -> dict:
    conn = get_db()
    cursor = conn.cursor()

    session_id = update_client_state(cursor, payload, utcnow())
    sysmon_serialized = json.dumps([e.model_dump() for e in payload.sysmon_events]) if payload.sysmon_events else "[]"

    cursor.execute("""
    INSERT INTO telemetry_logs (
        client_id, student_name, hostname, timestamp_utc, idle_seconds,
        is_idle, foreground_window, cpu_percent, ram_percent, is_remote_active, remote_id, sysmon_json, session_id
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        payload.client_id,
        payload.student_name,
        payload.hostname,
        payload.timestamp_utc,
        payload.idle_seconds,
        1 if payload.is_idle else 0,
        payload.foreground_window,
        payload.cpu_percent,
        payload.ram_percent,
        1 if payload.rustdesk_session.is_remote_active else 0,
        payload.rustdesk_session.remote_id,
        sysmon_serialized,
        session_id
    ))

    # Revisar si hay una orden de captura pendiente (con su motivo)
    cursor.execute(
        "SELECT request_screenshot, reason, requested_by FROM pending_commands WHERE client_id = ?",
        (payload.client_id,),
    )
    row = cursor.fetchone()
    request_screenshot = False
    screenshot_reason = ""
    requested_by = ""
    if row and row[0] == 1:
        request_screenshot = True
        screenshot_reason = row[1] or ""
        requested_by = row[2] or ""
        cursor.execute(
            "UPDATE pending_commands SET request_screenshot = 0 WHERE client_id = ?",
            (payload.client_id,),
        )

    conn.commit()
    conn.close()

    return {
        "status": "success",
        "client_id": payload.client_id,
        "session_id": session_id,
        "request_screenshot": request_screenshot,
        "screenshot_reason": screenshot_reason,
        "requested_by": requested_by,
    }

@app.post("/api/v1/screenshot")
async def receive_screenshot(
    file: UploadFile = File(...),
    client_id: str = Form(...),
    timestamp_utc: str = Form(...),
    trigger: str = Form("demand"),
    window_title: str = Form(""),
    reason: str = Form(""),
    requested_by: str = Form(""),
    token: str = Depends(verify_token)
):
    validate_client_id(client_id)

    # Nombre único: client_id validado + timestamp con microsegundos + sufijo aleatorio
    safe_ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
    filename = f"{client_id}_{safe_ts}_{uuid.uuid4().hex[:6]}.jpg"
    file_path = os.path.join(SCREENSHOTS_DIR, filename)

    h_obj = hashlib.sha256()
    with open(file_path, "wb") as buffer:
        while True:
            chunk = file.file.read(65536)
            if not chunk:
                break
            h_obj.update(chunk)
            buffer.write(chunk)
    img_sha256 = h_obj.hexdigest()

    with STATE_LOCK:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("""
        INSERT INTO screenshots (client_id, filename, timestamp_utc, trigger_mode, window_title, reason, requested_by, sha256)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (client_id, filename, timestamp_utc, trigger, window_title, reason[:300], requested_by[:64], img_sha256))
        append_audit(
            cursor,
            actor="agent",
            action="screenshot_saved",
            target=client_id,
            detail=f"file={filename}; sha256={img_sha256}; trigger={trigger}; requested_by={requested_by[:64]}",
        )
        conn.commit()
        conn.close()

    return {"status": "saved", "filename": filename, "sha256": img_sha256}

# ----------------------------------------------------------------------
# 4. Endpoints del Dashboard y Forense (RBAC + Bitácora SHA-256 + Export)
# ----------------------------------------------------------------------
@app.get("/api/v1/dashboard/me")
def get_current_user(user: DashboardUser = Depends(verify_dashboard)):
    perms = sorted(ROLE_PERMISSIONS.get(user.role, set()))
    return {"username": user.username, "role": user.role, "permissions": perms}

@app.get("/api/v1/screenshot/download/{filename}")
def download_screenshot(filename: str, user: DashboardUser = Depends(require_permission("view_screenshots"))):
    if not SCREENSHOT_FILENAME_RE.match(filename):
        raise HTTPException(status_code=400, detail="Nombre de archivo inválido.")
    file_path = os.path.join(SCREENSHOTS_DIR, filename)
    if os.path.isfile(file_path):
        return FileResponse(file_path, media_type="image/jpeg")
    raise HTTPException(status_code=404, detail="Captura no encontrada")

@app.get("/api/v1/dashboard/summary")
def get_dashboard_summary(user: DashboardUser = Depends(require_permission("view_dashboard"))):
    conn = get_db(row_factory=True)
    cursor = conn.cursor()

    cursor.execute("""
    SELECT t1.* FROM telemetry_logs t1
    INNER JOIN (
        SELECT client_id, MAX(id) as max_id
        FROM telemetry_logs
        GROUP BY client_id
    ) t2 ON t1.id = t2.max_id
    ORDER BY t1.client_id ASC
    """)
    rows = cursor.fetchall()

    cursor.execute("""
    SELECT s.client_id, s.last_seen_server, r.started_at AS session_started
    FROM client_state s LEFT JOIN remote_sessions r ON r.id = s.open_session_id
    """)
    states = {row["client_id"]: row for row in cursor.fetchall()}

    now = utcnow()
    clients = []
    for r in rows:
        sysmon_events = json.loads(r["sysmon_json"]) if r["sysmon_json"] else []
        st = states.get(r["client_id"])
        seen = parse_ts(st["last_seen_server"]) if st else None
        status = client_status(seen, bool(r["is_remote_active"]), bool(r["is_idle"]), now)
        clients.append({
            "client_id": r["client_id"],
            "student_name": r["student_name"],
            "hostname": r["hostname"],
            "last_seen": r["timestamp_utc"],
            "last_seen_server": seen.isoformat() if seen else None,
            "seconds_since_seen": round((now - seen).total_seconds()) if seen else None,
            "status": status,
            "session_started": st["session_started"] if st and status == "remote" else None,
            "idle_seconds": r["idle_seconds"],
            "is_idle": bool(r["is_idle"]),
            "foreground_window": r["foreground_window"],
            "cpu_percent": r["cpu_percent"],
            "ram_percent": r["ram_percent"],
            "is_remote_active": bool(r["is_remote_active"]),
            "latest_sysmon": sysmon_events[:2]
        })

    conn.close()
    return {
        "clients": clients,
        "telegram_enabled": telegram_enabled(),
        "offline_after_seconds": OFFLINE_AFTER_SECONDS,
        "current_user": {
            "username": user.username,
            "role": user.role,
            "permissions": sorted(ROLE_PERMISSIONS.get(user.role, set())),
        },
    }

@app.post("/api/v1/dashboard/request-screenshot/{client_id}")
def trigger_screenshot_order(
    client_id: str,
    body: ScreenshotRequest,
    user: DashboardUser = Depends(require_permission("request_screenshot")),
):
    validate_client_id(client_id)
    reason = body.reason.strip()
    if len(reason) < MIN_REASON_LENGTH:
        raise HTTPException(status_code=422, detail=f"El motivo debe tener al menos {MIN_REASON_LENGTH} caracteres.")

    now_iso = datetime.now(timezone.utc).isoformat()
    with STATE_LOCK:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("""
        INSERT INTO pending_commands (client_id, request_screenshot, reason, requested_by, requested_at)
        VALUES (?, 1, ?, ?, ?)
        ON CONFLICT(client_id) DO UPDATE SET
            request_screenshot = 1,
            reason = excluded.reason,
            requested_by = excluded.requested_by,
            requested_at = excluded.requested_at
        """, (client_id, reason, user.username, now_iso))
        append_audit(
            cursor,
            actor=f"{user.username} ({user.role})",
            action="screenshot_requested",
            target=client_id,
            detail=f"reason={reason}",
            ts=now_iso,
        )
        conn.commit()
        conn.close()
    notify(f"📸 <b>{h(user.username)}</b> solicitó una captura de <b>{h(client_id)}</b>.\nMotivo: {h(reason)}")
    return {"status": "order_queued", "client_id": client_id}

@app.get("/api/v1/dashboard/screenshots/{client_id}")
def get_client_screenshots(client_id: str, user: DashboardUser = Depends(require_permission("view_screenshots"))):
    conn = get_db(row_factory=True)
    cursor = conn.cursor()
    cursor.execute("""
    SELECT * FROM screenshots
    WHERE client_id = ?
    ORDER BY id DESC LIMIT 20
    """, (client_id,))
    rows = cursor.fetchall()
    results = []
    for r in rows:
        item = dict(r)
        stored_hash = item.get("sha256")
        if stored_hash and SCREENSHOT_FILENAME_RE.match(item.get("filename") or ""):
            disk_hash = file_sha256(os.path.join(SCREENSHOTS_DIR, item["filename"]))
            item["file_intact"] = bool(disk_hash and secrets.compare_digest(disk_hash, stored_hash))
        else:
            item["file_intact"] = None
        results.append(item)
    conn.close()
    return {"screenshots": results}

@app.get("/api/v1/dashboard/timeline/{client_id}")
def get_client_timeline(
    client_id: str,
    limit: int = 50,
    since: Optional[str] = None,
    until: Optional[str] = None,
    user: DashboardUser = Depends(require_permission("view_dashboard")),
):
    """Retorna la reconstrucción cronológica forense de la estación (con filtro opcional por fechas)."""
    limit = max(1, min(limit, 500))
    conn = get_db(row_factory=True)
    cursor = conn.cursor()
    clauses = ["client_id = ?"]
    params: list = [client_id]
    if since:
        clauses.append("timestamp_utc >= ?")
        params.append(since)
    if until:
        clauses.append("timestamp_utc <= ?")
        params.append(until)
    params.append(limit)
    cursor.execute(f"""
    SELECT id, timestamp_utc, idle_seconds, is_idle, foreground_window, is_remote_active, cpu_percent, ram_percent, sysmon_json, session_id
    FROM telemetry_logs
    WHERE {' AND '.join(clauses)}
    ORDER BY id DESC LIMIT ?
    """, params)
    rows = cursor.fetchall()
    timeline = []
    for r in rows:
        item = dict(r)
        item["sysmon_events"] = json.loads(item["sysmon_json"]) if item.get("sysmon_json") else []
        timeline.append(item)
    conn.close()
    return {"timeline": timeline}

@app.get("/api/v1/dashboard/sessions/{client_id}")
def get_client_sessions(
    client_id: str,
    limit: int = 20,
    since: Optional[str] = None,
    until: Optional[str] = None,
    user: DashboardUser = Depends(require_permission("view_dashboard")),
):
    """Sesiones remotas de RustDesk de la estación, de la más reciente a la más antigua."""
    limit = max(1, min(limit, 200))
    conn = get_db(row_factory=True)
    cursor = conn.cursor()
    clauses = ["client_id = ?"]
    params: list = [client_id]
    if since:
        clauses.append("started_at >= ?")
        params.append(since)
    if until:
        clauses.append("started_at <= ?")
        params.append(until)
    params.append(limit)
    cursor.execute(f"""
    SELECT id, client_id, started_at, ended_at, last_event_at, end_reason, max_idle_seconds, samples, sysmon_count, remote_id
    FROM remote_sessions WHERE {' AND '.join(clauses)} ORDER BY id DESC LIMIT ?
    """, params)
    sessions = []
    for r in cursor.fetchall():
        item = dict(r)
        start = parse_ts(r["started_at"])
        end = parse_ts(r["ended_at"]) or parse_ts(r["last_event_at"]) or start
        item["in_progress"] = r["ended_at"] is None
        item["duration_seconds"] = round((end - start).total_seconds()) if start and end else 0
        sessions.append(item)
    conn.close()
    return {"sessions": sessions}

@app.get("/api/v1/dashboard/sessions/{client_id}/{session_id}/events")
def get_session_events(
    client_id: str,
    session_id: int,
    user: DashboardUser = Depends(require_permission("view_dashboard")),
):
    """
    Correlación E_i ∈ S_k: registros de telemetría y eventos de Sysmon de la estación
    ocurridos dentro de la sesión remota indicada, en orden cronológico.
    """
    conn = get_db(row_factory=True)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM remote_sessions WHERE id = ? AND client_id = ?", (session_id, client_id))
    session = cursor.fetchone()
    if not session:
        conn.close()
        raise HTTPException(status_code=404, detail="Sesión no encontrada")
    cursor.execute("""
    SELECT timestamp_utc, idle_seconds, is_idle, foreground_window, sysmon_json
    FROM telemetry_logs WHERE session_id = ? ORDER BY id ASC LIMIT 2000
    """, (session_id,))
    events = []
    for r in cursor.fetchall():
        item = dict(r)
        item["sysmon_events"] = json.loads(item.pop("sysmon_json") or "[]")
        events.append(item)
    conn.close()
    return {"session": dict(session), "events": events}

@app.get("/api/v1/dashboard/audit")
def get_audit_log(limit: int = 100, user: DashboardUser = Depends(require_permission("verify_audit"))):
    """Devuelve las entradas más recientes de la bitácora forense encadenada SHA-256."""
    limit = max(1, min(limit, 500))
    conn = get_db(row_factory=True)
    cursor = conn.cursor()
    cursor.execute(
        "SELECT id, timestamp_utc, actor, action, target, detail, prev_hash, entry_hash FROM audit_log ORDER BY id DESC LIMIT ?",
        (limit,),
    )
    entries = [dict(r) for r in cursor.fetchall()]
    conn.close()
    return {"entries": entries}

@app.get("/api/v1/dashboard/audit/verify")
def verify_audit_endpoint(user: DashboardUser = Depends(require_permission("verify_audit"))):
    """Verifica criptográficamente toda la cadena SHA-256 de la bitácora forense."""
    return verify_audit_chain()

@app.get("/api/v1/dashboard/export/{kind}")
def export_forensic_data(
    kind: str,
    format: str = "csv",
    client_id: Optional[str] = None,
    since: Optional[str] = None,
    until: Optional[str] = None,
    user: DashboardUser = Depends(require_permission("export")),
):
    """Exporta sesiones remotas o la bitácora encadenada en formato CSV o JSON."""
    if kind not in ("sessions", "audit"):
        raise HTTPException(status_code=400, detail="Tipo de exportación inválido (use 'sessions' o 'audit').")
    fmt = format.lower()
    if fmt not in ("csv", "json"):
        raise HTTPException(status_code=400, detail="Formato inválido (use 'csv' o 'json').")

    conn = get_db(row_factory=True)
    cursor = conn.cursor()
    if kind == "sessions":
        clauses, params = [], []
        if client_id:
            validate_client_id(client_id)
            clauses.append("client_id = ?")
            params.append(client_id)
        if since:
            clauses.append("started_at >= ?")
            params.append(since)
        if until:
            clauses.append("started_at <= ?")
            params.append(until)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        cursor.execute(
            f"SELECT id, client_id, started_at, ended_at, end_reason, max_idle_seconds, samples, sysmon_count FROM remote_sessions {where} ORDER BY id ASC",
            params,
        )
        rows = [dict(r) for r in cursor.fetchall()]
        fields = ["id", "client_id", "started_at", "ended_at", "end_reason", "max_idle_seconds", "samples", "sysmon_count"]
    else:
        clauses, params = [], []
        if since:
            clauses.append("timestamp_utc >= ?")
            params.append(since)
        if until:
            clauses.append("timestamp_utc <= ?")
            params.append(until)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        cursor.execute(
            f"SELECT id, timestamp_utc, actor, action, target, detail, prev_hash, entry_hash FROM audit_log {where} ORDER BY id ASC",
            params,
        )
        rows = [dict(r) for r in cursor.fetchall()]
        fields = ["id", "timestamp_utc", "actor", "action", "target", "detail", "prev_hash", "entry_hash"]
    conn.close()

    if fmt == "json":
        return {"kind": kind, "exported_by": user.username, "count": len(rows), "records": rows}

    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fields)
    writer.writeheader()
    writer.writerows(rows)
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="rustdesk_{kind}.csv"'},
    )

@app.post("/api/v1/dashboard/telegram/test")
def telegram_test(user: DashboardUser = Depends(require_permission("test_telegram"))):
    """Envía un mensaje de prueba para comprobar la configuración del bot."""
    if not telegram_enabled():
        return {"enabled": False, "detail": "Faltan TELEGRAM_BOT_TOKEN o TELEGRAM_CHAT_ID en server/.env."}
    notify(f"✅ Prueba de conexión enviada por <b>{h(user.username)}</b> desde el dashboard ({fmt_local(utcnow())}).")
    return {"enabled": True, "detail": "Mensaje de prueba encolado."}

# ----------------------------------------------------------------------
# 5. Vista HTML del Dashboard de Supervisión
# ----------------------------------------------------------------------
# Todo dato que llega de los agentes (título de ventana, nombres, etc.) se
# escapa con esc() antes de insertarse en el DOM para evitar XSS almacenado.
DASHBOARD_HTML = """
    <!DOCTYPE html>
    <html lang="es">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>RustDesk Telemetry & Audit Console — UPT</title>
        <link rel="preconnect" href="https://fonts.googleapis.com">
        <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
        <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
        <script src="https://cdn.tailwindcss.com"></script>
        <style>
            :root { color-scheme: dark; }
            body {
                font-family: 'Inter', ui-sans-serif, system-ui, -apple-system, sans-serif;
                background:
                    radial-gradient(circle at 12% 8%, rgba(14, 165, 233, 0.14), transparent 36%),
                    radial-gradient(circle at 88% 4%, rgba(16, 185, 129, 0.10), transparent 32%),
                    #070d1a;
            }
            .font-mono { font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, monospace; }
            .glass {
                background: rgba(15, 23, 42, 0.78);
                backdrop-filter: blur(14px);
                -webkit-backdrop-filter: blur(14px);
            }
            .card-surface {
                background: linear-gradient(180deg, rgba(30, 41, 59, 0.72) 0%, rgba(15, 23, 42, 0.88) 100%);
            }
            ::-webkit-scrollbar { width: 8px; height: 8px; }
            ::-webkit-scrollbar-track { background: #0b1324; }
            ::-webkit-scrollbar-thumb { background: #334155; border-radius: 999px; }
            ::-webkit-scrollbar-thumb:hover { background: #475569; }
            .filter-pill[aria-pressed="true"] {
                background: rgba(56, 189, 248, 0.18);
                border-color: rgba(56, 189, 248, 0.65);
                color: #e0f2fe;
            }
            @keyframes slideIn {
                from { opacity: 0; transform: translateY(10px); }
                to { opacity: 1; transform: translateY(0); }
            }
            .toast-in { animation: slideIn 0.2s ease-out forwards; }
        </style>
    </head>
    <body class="text-slate-100 min-h-screen flex flex-col">
        <!-- Cabecera fija glassmorphism -->
        <header class="sticky top-0 z-40 glass border-b border-slate-800/90">
            <div class="max-w-7xl mx-auto px-4 sm:px-6 py-3.5 flex flex-wrap justify-between items-center gap-4">
                <div class="flex items-center gap-3">
                    <div class="w-10 h-10 rounded-xl bg-gradient-to-br from-sky-500 to-teal-500 flex items-center justify-center font-extrabold text-slate-950 shadow-lg shadow-sky-500/20 select-none">
                        RD
                    </div>
                    <div>
                        <div class="flex items-center gap-2 flex-wrap">
                            <h1 class="text-lg sm:text-xl font-bold tracking-tight text-white">RustDesk Telemetry &amp; Audit</h1>
                            <span class="px-2 py-0.5 rounded-md text-[10px] font-semibold uppercase tracking-wider bg-sky-500/15 text-sky-300 border border-sky-500/30">
                                Consola Forense
                            </span>
                        </div>
                        <p class="text-xs text-slate-400">Sistemas Operativos II · Universidad Privada de Tacna · Ley N° 31572</p>
                    </div>
                </div>

                <div class="flex flex-wrap gap-2 items-center justify-end">
                    <span id="roleBadge" class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-medium bg-indigo-500/15 text-indigo-200 border border-indigo-500/30">
                        <span class="w-1.5 h-1.5 rounded-full bg-indigo-400"></span>
                        <span>Rol: …</span>
                    </span>
                    <span id="syncBadge" class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-medium bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                        <span class="relative flex h-2 w-2">
                            <span class="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75"></span>
                            <span class="relative inline-flex rounded-full h-2 w-2 bg-emerald-400"></span>
                        </span>
                        <span id="syncText">En vivo</span>
                    </span>
                    <span id="telegramBadge" class="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-medium bg-slate-800 text-slate-400 border border-slate-700">
                        Telegram: …
                    </span>
                    <button id="telegramTest" data-action="telegram-test" class="hidden text-xs px-3 py-1.5 rounded-lg border border-sky-500/40 bg-sky-500/10 text-sky-300 hover:bg-sky-500/20 transition font-medium">
                        Probar Telegram
                    </button>
                    <button data-action="audit-modal" class="inline-flex items-center gap-1.5 text-xs px-3 py-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20 transition font-semibold">
                        <svg class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 3l7 4v5c0 5-3.5 8.5-7 9-3.5-.5-7-4-7-9V7l7-4z"/><path d="M9 12l2 2 4-4"/></svg>
                        Integridad SHA-256
                    </button>
                </div>
            </div>
        </header>

        <main class="max-w-7xl w-full mx-auto px-4 sm:px-6 py-6 space-y-6 flex-1">
            <!-- Resumen KPI -->
            <section class="grid grid-cols-2 lg:grid-cols-4 gap-4" aria-label="Resumen operativo">
                <div class="card-surface rounded-2xl p-4 border border-slate-800 shadow-lg">
                    <div class="flex items-center justify-between text-slate-400 text-xs font-medium">
                        <span>Estaciones registradas</span>
                        <span class="w-8 h-8 rounded-lg bg-sky-500/10 text-sky-400 flex items-center justify-center">
                            <svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></svg>
                        </span>
                    </div>
                    <p id="kpiTotal" class="text-3xl font-extrabold text-white mt-2 tabular-nums">0</p>
                    <p id="kpiOnlineSub" class="text-[11px] text-emerald-400 mt-1">0 activas reportando</p>
                </div>

                <div class="card-surface rounded-2xl p-4 border border-amber-500/25 shadow-lg">
                    <div class="flex items-center justify-between text-slate-400 text-xs font-medium">
                        <span>Sesiones remotas</span>
                        <span class="w-8 h-8 rounded-lg bg-amber-500/15 text-amber-400 flex items-center justify-center">
                            <svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M8 12h8M12 8l4 4-4 4"/></svg>
                        </span>
                    </div>
                    <p id="kpiRemote" class="text-3xl font-extrabold text-amber-300 mt-2 tabular-nums">0</p>
                    <p class="text-[11px] text-slate-400 mt-1">Conexiones RustDesk activas</p>
                </div>

                <div class="card-surface rounded-2xl p-4 border border-slate-800 shadow-lg">
                    <div class="flex items-center justify-between text-slate-400 text-xs font-medium">
                        <span>Inactivas</span>
                        <span class="w-8 h-8 rounded-lg bg-slate-700/60 text-slate-300 flex items-center justify-center">
                            <svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>
                        </span>
                    </div>
                    <p id="kpiIdle" class="text-3xl font-extrabold text-slate-200 mt-2 tabular-nums">0</p>
                    <p class="text-[11px] text-slate-400 mt-1">Sin teclado ni mouse</p>
                </div>

                <div class="card-surface rounded-2xl p-4 border border-rose-500/25 shadow-lg">
                    <div class="flex items-center justify-between text-slate-400 text-xs font-medium">
                        <span>Sin señal</span>
                        <span class="w-8 h-8 rounded-lg bg-rose-500/15 text-rose-400 flex items-center justify-center">
                            <svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4M12 17h.01"/></svg>
                        </span>
                    </div>
                    <p id="kpiOffline" class="text-3xl font-extrabold text-rose-300 mt-2 tabular-nums">0</p>
                    <p id="kpiOfflineSub" class="text-[11px] text-slate-400 mt-1">Umbral: 60 s sin reportes</p>
                </div>
            </section>

            <!-- Barra de filtros, búsqueda y control de actualización -->
            <section class="flex flex-wrap items-center justify-between gap-3 bg-slate-900/70 border border-slate-800 rounded-2xl p-3">
                <div class="flex flex-wrap items-center gap-1.5" id="filterBar" role="group" aria-label="Filtrar estaciones">
                    <button data-filter="all" aria-pressed="true" class="filter-pill px-3 py-1.5 rounded-xl text-xs font-medium border border-slate-700/80 text-slate-300 hover:border-slate-500 transition">
                        Todas <span id="cnt-all" class="ml-1 text-[10px] opacity-80">0</span>
                    </button>
                    <button data-filter="remote" aria-pressed="false" class="filter-pill px-3 py-1.5 rounded-xl text-xs font-medium border border-slate-700/80 text-amber-300 hover:border-amber-500/60 transition">
                        Sesión Remota <span id="cnt-remote" class="ml-1 text-[10px] opacity-80">0</span>
                    </button>
                    <button data-filter="online" aria-pressed="false" class="filter-pill px-3 py-1.5 rounded-xl text-xs font-medium border border-slate-700/80 text-emerald-300 hover:border-emerald-500/60 transition">
                        En línea <span id="cnt-online" class="ml-1 text-[10px] opacity-80">0</span>
                    </button>
                    <button data-filter="idle" aria-pressed="false" class="filter-pill px-3 py-1.5 rounded-xl text-xs font-medium border border-slate-700/80 text-slate-300 hover:border-slate-500 transition">
                        Inactivas <span id="cnt-idle" class="ml-1 text-[10px] opacity-80">0</span>
                    </button>
                    <button data-filter="offline" aria-pressed="false" class="filter-pill px-3 py-1.5 rounded-xl text-xs font-medium border border-slate-700/80 text-rose-300 hover:border-rose-500/60 transition">
                        Sin señal <span id="cnt-offline" class="ml-1 text-[10px] opacity-80">0</span>
                    </button>
                </div>

                <div class="flex items-center gap-2 flex-1 sm:flex-initial justify-end">
                    <div class="relative flex-1 sm:w-64">
                        <svg class="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7"/><path d="M21 21l-4.35-4.35"/></svg>
                        <input id="searchInput" type="search" placeholder="Buscar estación, alumno o ventana…"
                               class="w-full pl-8 pr-3 py-1.5 text-xs rounded-xl bg-slate-950/90 border border-slate-700/80 text-slate-100 placeholder-slate-500 focus:outline-none focus:border-sky-500 transition" />
                    </div>
                    <button id="pauseBtn" data-action="toggle-pause" class="px-3 py-1.5 rounded-xl text-xs font-medium border border-slate-700 bg-slate-800/80 text-slate-300 hover:bg-slate-700 transition whitespace-nowrap">
                        Pausar
                    </button>
                    <button data-action="manual-refresh" title="Actualizar ahora" class="p-1.5 rounded-xl border border-slate-700 bg-slate-800/80 text-slate-300 hover:bg-slate-700 hover:text-white transition">
                        <svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12a9 9 0 1 1-2.64-6.36L21 8"/><path d="M21 3v5h-5"/></svg>
                    </button>
                </div>
            </section>

            <!-- Grilla de estaciones -->
            <section class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-5" id="clientsGrid">
                <div class="p-10 card-surface border border-slate-800 rounded-2xl text-center text-slate-400 col-span-full">
                    Cargando estaciones de trabajo…
                </div>
            </section>

            <!-- Modal de Solicitud de Captura (Ley N° 31572) -->
            <div id="captureModal" data-backdrop="captureModal" class="hidden fixed inset-0 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4 z-50">
                <div class="bg-slate-900 border border-slate-700/90 rounded-2xl max-w-lg w-full p-6 space-y-4 shadow-2xl">
                    <div class="flex justify-between items-start gap-3 border-b border-slate-800 pb-3">
                        <div>
                            <h3 class="text-base font-bold text-sky-300">Captura bajo demanda</h3>
                            <p id="captureTargetLabel" class="text-xs text-slate-400 mt-0.5"></p>
                        </div>
                        <button data-close="captureModal" class="text-slate-400 hover:text-white text-lg leading-none px-2 py-1 rounded-lg hover:bg-slate-800">&times;</button>
                    </div>
                    <div class="p-3 rounded-xl bg-amber-500/10 border border-amber-500/30 text-xs text-amber-200 leading-relaxed">
                        <strong>Ley N° 31572 (Teletrabajo):</strong> la captura requiere motivo justificado, mostrará un aviso visible al trabajador y solo se ejecutará dentro del horario laboral autorizado (08:00–18:00). Queda registrada en la bitácora SHA-256.
                    </div>
                    <div class="space-y-2">
                        <label for="captureReasonInput" class="block text-xs font-medium text-slate-300">Motivo justificado</label>
                        <textarea id="captureReasonInput" rows="3" maxlength="300" placeholder="Ej.: Verificación de incidente reportado en el ticket #42 durante sesión remota…"
                                  class="w-full rounded-xl bg-slate-950 border border-slate-700 p-3 text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-sky-500"></textarea>
                        <div class="flex justify-between items-center text-[11px]">
                            <div class="flex flex-wrap gap-1.5">
                                <button type="button" data-preset="Verificación de incidente técnico durante soporte remoto" class="px-2 py-0.5 rounded-md bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700">Incidente soporte</button>
                                <button type="button" data-preset="Auditoría programada de sesión remota RustDesk" class="px-2 py-0.5 rounded-md bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700">Auditoría sesión</button>
                            </div>
                            <span id="captureCharCount" class="font-mono text-slate-400">0 / __MIN_REASON_LENGTH__ mín.</span>
                        </div>
                    </div>
                    <div class="flex justify-end gap-2 pt-2 border-t border-slate-800">
                        <button data-close="captureModal" class="px-4 py-2 rounded-xl text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 transition">Cancelar</button>
                        <button id="captureSubmitBtn" data-action="capture-submit" class="px-4 py-2 rounded-xl text-xs font-semibold bg-sky-600 hover:bg-sky-500 text-white transition shadow-lg shadow-sky-600/20">
                            Enviar orden de captura
                        </button>
                    </div>
                </div>
            </div>

            <!-- Modal de Galería de Capturas -->
            <div id="screenshotModal" data-backdrop="screenshotModal" class="hidden fixed inset-0 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4 z-50">
                <div class="bg-slate-900 border border-slate-700/90 rounded-2xl max-w-5xl w-full p-6 space-y-4 max-h-[90vh] flex flex-col shadow-2xl">
                    <div class="flex justify-between items-center border-b border-slate-800 pb-3">
                        <h3 class="text-base font-bold text-sky-300" id="modalTitle">Capturas de Pantalla</h3>
                        <button data-close="screenshotModal" class="text-slate-400 hover:text-white text-sm px-2.5 py-1 rounded-lg hover:bg-slate-800">&times; Cerrar</button>
                    </div>
                    <div id="modalGallery" class="grid grid-cols-1 md:grid-cols-2 gap-4 overflow-y-auto pr-1"></div>
                </div>
            </div>

            <!-- Lightbox para inspección completa de captura -->
            <div id="lightboxModal" data-backdrop="lightboxModal" class="hidden fixed inset-0 bg-black/90 backdrop-blur-sm flex items-center justify-center p-4 z-[60]">
                <div class="max-w-5xl w-full space-y-3">
                    <div class="flex justify-between items-center text-xs text-slate-300">
                        <span id="lightboxMeta" class="font-mono truncate"></span>
                        <button data-close="lightboxModal" class="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-white">&times; Cerrar</button>
                    </div>
                    <img id="lightboxImg" src="" alt="Captura ampliada" class="w-full max-h-[80vh] object-contain rounded-xl border border-slate-700 bg-slate-950" />
                    <p id="lightboxHash" class="text-[11px] font-mono text-emerald-400 break-all"></p>
                </div>
            </div>

            <!-- Modal de Línea de Tiempo Forense -->
            <div id="timelineModal" data-backdrop="timelineModal" class="hidden fixed inset-0 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4 z-50">
                <div class="bg-slate-900 border border-slate-700/90 rounded-2xl max-w-5xl w-full p-6 space-y-4 max-h-[90vh] flex flex-col shadow-2xl">
                    <div class="flex justify-between items-center border-b border-slate-800 pb-3 gap-3 flex-wrap">
                        <h3 class="text-base font-bold text-emerald-300" id="timelineTitle">Línea de Tiempo Forense</h3>
                        <div class="flex items-center gap-2 flex-wrap">
                            <input id="tlSince" type="datetime-local" class="text-[11px] rounded-lg bg-slate-950 border border-slate-700 px-2 py-1 text-slate-200" title="Desde" />
                            <input id="tlUntil" type="datetime-local" class="text-[11px] rounded-lg bg-slate-950 border border-slate-700 px-2 py-1 text-slate-200" title="Hasta" />
                            <button data-action="timeline-filter" class="text-xs px-2.5 py-1 rounded-lg bg-emerald-700 hover:bg-emerald-600 text-white font-medium">Filtrar</button>
                            <button data-action="timeline-reset" class="text-xs px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300">Limpiar</button>
                            <button data-close="timelineModal" class="text-slate-400 hover:text-white text-sm px-2 py-1 rounded-lg hover:bg-slate-800">&times; Cerrar</button>
                        </div>
                    </div>
                    <div id="timelineContent" class="space-y-2 text-xs overflow-y-auto pr-1"></div>
                </div>
            </div>

            <!-- Modal de Sesiones Remotas y eventos correlacionados -->
            <div id="sessionsModal" data-backdrop="sessionsModal" class="hidden fixed inset-0 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4 z-50">
                <div class="bg-slate-900 border border-slate-700/90 rounded-2xl max-w-5xl w-full p-6 space-y-4 max-h-[90vh] flex flex-col shadow-2xl">
                    <div class="flex justify-between items-center border-b border-slate-800 pb-3 gap-3 flex-wrap">
                        <h3 class="text-base font-bold text-amber-300" id="sessionsTitle">Sesiones remotas</h3>
                        <div class="flex items-center gap-2 flex-wrap">
                            <a id="sessionsExportCsv" href="/api/v1/dashboard/export/sessions?format=csv" class="text-xs px-3 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200">Exportar CSV</a>
                            <button data-close="sessionsModal" class="text-slate-400 hover:text-white text-sm px-2.5 py-1 rounded-lg hover:bg-slate-800">&times; Cerrar</button>
                        </div>
                    </div>
                    <div id="sessionsContent" class="space-y-2 text-xs overflow-y-auto pr-1"></div>
                </div>
            </div>

            <!-- Modal de Bitácora Encadenada SHA-256 -->
            <div id="auditModal" data-backdrop="auditModal" class="hidden fixed inset-0 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4 z-50">
                <div class="bg-slate-900 border border-slate-700/90 rounded-2xl max-w-5xl w-full p-6 space-y-4 max-h-[90vh] flex flex-col shadow-2xl">
                    <div class="flex justify-between items-center border-b border-slate-800 pb-3 gap-3 flex-wrap">
                        <div>
                            <h3 class="text-base font-bold text-emerald-300">Bitácora Forense Encadenada (SHA-256)</h3>
                            <p class="text-[11px] text-slate-400">Encadenamiento criptográfico de eventos críticos (Lone &amp; Mir, 2019)</p>
                        </div>
                        <div class="flex items-center gap-2 flex-wrap">
                            <button data-action="audit-verify" class="text-xs px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold transition">Re-verificar cadena</button>
                            <a href="/api/v1/dashboard/export/audit?format=csv" class="text-xs px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200">Bitácora CSV</a>
                            <a href="/api/v1/dashboard/export/audit?format=json" target="_blank" rel="noopener" class="text-xs px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200">JSON</a>
                            <a href="/api/v1/dashboard/export/sessions?format=csv" class="text-xs px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200">Sesiones CSV</a>
                            <button data-close="auditModal" class="text-slate-400 hover:text-white text-sm px-2.5 py-1 rounded-lg hover:bg-slate-800">&times; Cerrar</button>
                        </div>
                    </div>
                    <div id="auditStatus" class="p-3.5 rounded-xl bg-slate-950 border border-slate-800 text-xs text-slate-300"></div>
                    <div id="auditContent" class="space-y-2 text-xs overflow-y-auto pr-1"></div>
                </div>
            </div>
        </main>

        <!-- Contenedor de notificaciones Toast -->
        <div id="toastContainer" class="fixed bottom-5 right-5 z-[70] space-y-2 max-w-sm w-full pointer-events-none"></div>

        <script>
            const MIN_REASON_LENGTH = __MIN_REASON_LENGTH__;

            // Escapa cualquier valor antes de insertarlo como HTML (anti-XSS).
            function esc(value) {
                return String(value ?? '')
                    .replace(/&/g, '&amp;')
                    .replace(/</g, '&lt;')
                    .replace(/>/g, '&gt;')
                    .replace(/"/g, '&quot;')
                    .replace(/'/g, '&#39;');
            }

            // URL absoluta sin credenciales embebidas (fetch rechaza URLs tipo usuario:clave@host)
            function apiFetch(path, options) {
                return fetch(location.origin + path, Object.assign({ credentials: 'same-origin' }, options || {}));
            }

            function timeOf(ts) {
                const s = String(ts ?? '');
                const i = s.indexOf('T');
                return i >= 0 ? s.slice(i + 1, i + 9) : s;
            }

            function fmtTime(ts, withDate) {
                if (!ts) return '—';
                const d = new Date(ts);
                if (isNaN(d)) return esc(ts);
                const opts = withDate
                    ? { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }
                    : { hour: '2-digit', minute: '2-digit', second: '2-digit' };
                return d.toLocaleString('es-PE', opts);
            }

            function fmtDur(sec) {
                sec = Math.max(0, Math.round(sec || 0));
                const h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60;
                if (h) return h + ' h ' + String(m).padStart(2, '0') + ' min';
                if (m) return m + ' min ' + String(s).padStart(2, '0') + ' s';
                return s + ' s';
            }

            function barColor(pct) {
                if (pct >= 85) return 'bg-rose-500';
                if (pct >= 60) return 'bg-amber-400';
                return 'bg-sky-400';
            }

            function showToast(message, kind = 'info') {
                const colors = {
                    success: 'bg-emerald-950/95 border-emerald-600/70 text-emerald-200',
                    error: 'bg-rose-950/95 border-rose-600/70 text-rose-200',
                    info: 'bg-slate-900/95 border-sky-500/60 text-sky-200',
                };
                const box = document.getElementById('toastContainer');
                const el = document.createElement('div');
                el.className = 'toast-in pointer-events-auto px-4 py-3 rounded-xl border shadow-xl text-xs leading-relaxed ' + (colors[kind] || colors.info);
                el.textContent = message;
                box.appendChild(el);
                setTimeout(() => { el.style.opacity = '0'; el.style.transition = 'opacity 0.25s'; setTimeout(() => el.remove(), 260); }, 4200);
            }

            const STATUS = {
                offline: { label: 'Sin señal', badge: 'bg-rose-500/15 text-rose-300 border-rose-500/40', dot: 'bg-rose-400', bar: 'from-rose-500 to-rose-700', ping: false },
                remote:  { label: 'Sesión Remota', badge: 'bg-amber-500/15 text-amber-300 border-amber-500/40', dot: 'bg-amber-400', bar: 'from-amber-400 to-orange-500', ping: true },
                idle:    { label: 'Inactiva', badge: 'bg-slate-700/60 text-slate-300 border-slate-600', dot: 'bg-slate-400', bar: 'from-slate-500 to-slate-700', ping: false },
                online:  { label: 'En línea', badge: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40', dot: 'bg-emerald-400', bar: 'from-emerald-400 to-teal-500', ping: true }
            };

            let CURRENT_PERMS = new Set();
            let ALL_CLIENTS = [];
            let ACTIVE_FILTER = 'all';
            let SEARCH_QUERY = '';
            let AUTO_PAUSED = false;
            let CAPTURE_CLIENT = null;
            let TIMELINE_CLIENT = null;

            async function fetchSummary() {
                try {
                    const res = await apiFetch('/api/v1/dashboard/summary');
                    if (!res.ok) throw new Error('HTTP ' + res.status);
                    const data = await res.json();
                    if (data.current_user) {
                        CURRENT_PERMS = new Set(data.current_user.permissions || []);
                        document.getElementById('roleBadge').innerHTML =
                            `<span class="w-1.5 h-1.5 rounded-full bg-indigo-400"></span><span>${esc(data.current_user.username)} · <strong>${esc(data.current_user.role)}</strong></span>`;
                    }
                    ALL_CLIENTS = data.clients || [];
                    if (data.offline_after_seconds) {
                        document.getElementById('kpiOfflineSub').textContent = `Umbral: ${data.offline_after_seconds} s sin reportes`;
                    }
                    updateKpisAndCounters();
                    renderClients();

                    const badge = document.getElementById('telegramBadge');
                    badge.textContent = data.telegram_enabled ? 'Telegram: activo' : 'Telegram: desactivado';
                    badge.className = 'inline-flex items-center px-2.5 py-1 rounded-full text-xs font-medium border ' +
                        (data.telegram_enabled
                            ? 'bg-sky-500/15 text-sky-300 border-sky-500/40'
                            : 'bg-slate-800/80 text-slate-400 border-slate-700');
                    const canTestTg = data.telegram_enabled && CURRENT_PERMS.has('test_telegram');
                    document.getElementById('telegramTest').classList.toggle('hidden', !canTestTg);
                    document.getElementById('syncText').textContent = AUTO_PAUSED
                        ? 'Pausado'
                        : 'En vivo · ' + new Date().toLocaleTimeString('es-PE', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
                } catch(e) {
                    console.error('Error al obtener telemetría:', e);
                    document.getElementById('syncText').textContent = 'Sin conexión con API';
                }
            }

            function updateKpisAndCounters() {
                const counts = { all: ALL_CLIENTS.length, online: 0, remote: 0, idle: 0, offline: 0 };
                for (const c of ALL_CLIENTS) {
                    if (c.status in counts) counts[c.status]++;
                }
                document.getElementById('kpiTotal').textContent = counts.all;
                document.getElementById('kpiOnlineSub').textContent = `${counts.online + counts.remote} activas reportando`;
                document.getElementById('kpiRemote').textContent = counts.remote;
                document.getElementById('kpiIdle').textContent = counts.idle;
                document.getElementById('kpiOffline').textContent = counts.offline;
                for (const k of Object.keys(counts)) {
                    const el = document.getElementById('cnt-' + k);
                    if (el) el.textContent = counts[k];
                }
            }

            function renderClients() {
                const grid = document.getElementById('clientsGrid');
                if (!ALL_CLIENTS.length) {
                    grid.innerHTML = `
                        <div class="p-12 card-surface border border-slate-800 rounded-2xl text-center col-span-full space-y-2">
                            <p class="text-slate-300 font-semibold">Esperando conexión de estaciones Windows…</p>
                            <p class="text-xs text-slate-500">En cuanto un agente envíe su primer heartbeat aparecerá aquí automáticamente.</p>
                        </div>`;
                    return;
                }

                const q = SEARCH_QUERY.trim().toLowerCase();
                const filtered = ALL_CLIENTS.filter(c => {
                    if (ACTIVE_FILTER !== 'all' && c.status !== ACTIVE_FILTER) return false;
                    if (!q) return true;
                    return (
                        String(c.client_id || '').toLowerCase().includes(q) ||
                        String(c.student_name || '').toLowerCase().includes(q) ||
                        String(c.hostname || '').toLowerCase().includes(q) ||
                        String(c.foreground_window || '').toLowerCase().includes(q)
                    );
                });

                if (!filtered.length) {
                    grid.innerHTML = `
                        <div class="p-10 card-surface border border-slate-800 rounded-2xl text-center col-span-full text-slate-400 text-sm">
                            Ninguna estación coincide con el filtro actual.
                        </div>`;
                    return;
                }

                grid.innerHTML = filtered.map(c => {
                    const st = STATUS[c.status] || STATUS.online;
                    const offline = c.status === 'offline';
                    const cpu = Math.max(0, Math.min(100, Number(c.cpu_percent) || 0));
                    const ram = Math.max(0, Math.min(100, Number(c.ram_percent) || 0));
                    let callout = '';
                    if (offline) {
                        callout = `<div class="px-3 py-2 rounded-xl bg-rose-500/10 border border-rose-500/30 text-[11px] text-rose-200">
                            Último reporte: <strong>${c.last_seen_server ? fmtTime(c.last_seen_server, true) + ' (hace ' + fmtDur(c.seconds_since_seen) + ')' : 'desconocido'}</strong>
                        </div>`;
                    } else if (c.status === 'remote' && c.session_started) {
                        callout = `<div class="px-3 py-2 rounded-xl bg-amber-500/10 border border-amber-500/30 text-[11px] text-amber-200 flex justify-between items-center">
                            <span>Sesión RustDesk activa</span>
                            <span class="font-mono">desde ${fmtTime(c.session_started)}</span>
                        </div>`;
                    }
                    const sysmonPreview = (c.latest_sysmon && c.latest_sysmon.length)
                        ? `<p class="text-[11px] text-emerald-300/90 truncate font-mono" title="${esc(c.latest_sysmon[0].summary)}">Sysmon EID ${esc(c.latest_sysmon[0].event_id)}: ${esc(c.latest_sysmon[0].summary)}</p>`
                        : '';
                    const pingHtml = st.ping
                        ? `<span class="relative flex h-2 w-2"><span class="animate-ping absolute inline-flex h-full w-full rounded-full ${st.dot} opacity-75"></span><span class="relative inline-flex rounded-full h-2 w-2 ${st.dot}"></span></span>`
                        : `<span class="inline-flex rounded-full h-2 w-2 ${st.dot}"></span>`;

                    return `
                    <article class="card-surface rounded-2xl border ${offline ? 'border-rose-900/70' : 'border-slate-800 hover:border-slate-700'} shadow-xl overflow-hidden flex flex-col transition">
                        <div class="h-1 w-full bg-gradient-to-r ${st.bar}"></div>
                        <div class="p-5 space-y-4 flex-1 flex flex-col">
                            <div class="flex justify-between items-start gap-3">
                                <div class="min-w-0 ${offline ? 'opacity-65' : ''}">
                                    <div class="flex items-center gap-2 flex-wrap">
                                        <h2 class="font-bold text-base text-white truncate">${esc(c.client_id)}</h2>
                                        ${c.hostname ? `<span class="text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-800 text-slate-400 border border-slate-700/80">${esc(c.hostname)}</span>` : ''}
                                    </div>
                                    <p class="text-xs text-slate-400 truncate mt-0.5">${esc(c.student_name)}</p>
                                </div>
                                <span class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-semibold border whitespace-nowrap ${st.badge}">
                                    ${pingHtml}
                                    ${st.label}
                                </span>
                            </div>

                            ${callout}

                            <div class="space-y-3 bg-slate-950/65 border border-slate-800/80 p-3.5 rounded-xl flex-1 ${offline ? 'opacity-55' : ''}">
                                <div>
                                    <span class="text-[10px] uppercase tracking-wider text-slate-500 font-semibold">Ventana activa</span>
                                    <p class="font-mono text-xs text-sky-300 truncate mt-0.5" title="${esc(c.foreground_window)}">${esc(c.foreground_window)}</p>
                                </div>

                                <div class="grid grid-cols-2 gap-3 pt-1">
                                    <div>
                                        <div class="flex justify-between text-[11px] mb-1">
                                            <span class="text-slate-400">CPU</span>
                                            <span class="font-mono text-slate-200">${esc(cpu.toFixed(1))}%</span>
                                        </div>
                                        <div class="h-1.5 w-full bg-slate-800 rounded-full overflow-hidden">
                                            <div class="h-full rounded-full ${barColor(cpu)} transition-all duration-300" style="width:${cpu}%"></div>
                                        </div>
                                    </div>
                                    <div>
                                        <div class="flex justify-between text-[11px] mb-1">
                                            <span class="text-slate-400">RAM</span>
                                            <span class="font-mono text-slate-200">${esc(ram.toFixed(1))}%</span>
                                        </div>
                                        <div class="h-1.5 w-full bg-slate-800 rounded-full overflow-hidden">
                                            <div class="h-full rounded-full ${barColor(ram)} transition-all duration-300" style="width:${ram}%"></div>
                                        </div>
                                    </div>
                                </div>

                                <div class="flex items-center justify-between text-[11px] pt-1 border-t border-slate-800/70">
                                    <span class="text-slate-400">Inactividad física</span>
                                    <span class="font-mono font-semibold ${c.is_idle ? 'text-rose-400' : 'text-emerald-400'}">${fmtDur(c.idle_seconds)} ${c.is_idle ? '· Inactivo' : ''}</span>
                                </div>
                                ${sysmonPreview}
                            </div>

                            <div class="flex flex-wrap gap-2 pt-1">
                                ${CURRENT_PERMS.has('request_screenshot') ? `<button data-action="capture" data-client="${esc(c.client_id)}" class="flex-1 min-w-[74px] bg-sky-600 hover:bg-sky-500 text-white text-xs py-2 px-2.5 rounded-xl transition font-semibold shadow-sm">Captura</button>` : ''}
                                ${CURRENT_PERMS.has('view_screenshots') ? `<button data-action="gallery" data-client="${esc(c.client_id)}" class="flex-1 min-w-[74px] bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs py-2 px-2.5 rounded-xl transition font-medium">Galería</button>` : ''}
                                <button data-action="timeline" data-client="${esc(c.client_id)}" class="flex-1 min-w-[74px] bg-emerald-700/90 hover:bg-emerald-600 text-white text-xs py-2 px-2.5 rounded-xl transition font-medium">Timeline</button>
                                <button data-action="sessions" data-client="${esc(c.client_id)}" class="flex-1 min-w-[74px] bg-amber-600/90 hover:bg-amber-500 text-white text-xs py-2 px-2.5 rounded-xl transition font-medium">Sesiones</button>
                            </div>
                        </div>
                    </article>`;
                }).join('');
            }

            async function testTelegram() {
                try {
                    const res = await apiFetch('/api/v1/dashboard/telegram/test', { method: 'POST' });
                    const data = await res.json();
                    showToast(data.detail || 'Prueba procesada.', data.enabled ? 'success' : 'info');
                } catch(e) {
                    showToast('No se pudo contactar al servidor.', 'error');
                }
            }

            function openCaptureModal(clientId) {
                CAPTURE_CLIENT = clientId;
                document.getElementById('captureTargetLabel').textContent = 'Estación destino: ' + clientId;
                const inp = document.getElementById('captureReasonInput');
                inp.value = '';
                updateCaptureCounter();
                document.getElementById('captureModal').classList.remove('hidden');
                inp.focus();
            }

            function updateCaptureCounter() {
                const len = document.getElementById('captureReasonInput').value.trim().length;
                const el = document.getElementById('captureCharCount');
                el.textContent = `${len} / ${MIN_REASON_LENGTH} mín.`;
                el.className = 'font-mono ' + (len >= MIN_REASON_LENGTH ? 'text-emerald-400' : 'text-slate-400');
            }

            async function submitCaptureOrder() {
                if (!CAPTURE_CLIENT) return;
                const reason = document.getElementById('captureReasonInput').value.trim();
                if (reason.length < MIN_REASON_LENGTH) {
                    showToast(`El motivo debe tener al menos ${MIN_REASON_LENGTH} caracteres.`, 'error');
                    return;
                }
                try {
                    const res = await apiFetch('/api/v1/dashboard/request-screenshot/' + encodeURIComponent(CAPTURE_CLIENT), {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ reason })
                    });
                    if (!res.ok) {
                        const err = await res.json().catch(() => ({}));
                        throw new Error(err.detail || ('HTTP ' + res.status));
                    }
                    closeModal('captureModal');
                    showToast(`Orden de captura enviada a ${CAPTURE_CLIENT}. Se ejecutará solo en horario laboral.`, 'success');
                } catch(e) {
                    showToast('No se pudo enviar la orden: ' + e.message, 'error');
                }
            }

            async function viewSessions(clientId) {
                document.getElementById('sessionsTitle').textContent = 'Sesiones remotas · ' + clientId;
                document.getElementById('sessionsExportCsv').href = '/api/v1/dashboard/export/sessions?format=csv&client_id=' + encodeURIComponent(clientId);
                const content = document.getElementById('sessionsContent');
                content.innerHTML = '<p class="text-slate-400">Cargando sesiones…</p>';
                document.getElementById('sessionsModal').classList.remove('hidden');

                const res = await apiFetch('/api/v1/dashboard/sessions/' + encodeURIComponent(clientId));
                const data = await res.json();
                if (!data.sessions || data.sessions.length === 0) {
                    content.innerHTML = '<p class="text-slate-400 py-6 text-center">Esta estación todavía no tiene sesiones remotas registradas.</p>';
                    return;
                }
                content.innerHTML = `
                    <p class="text-slate-400 mb-2">Cada sesión agrupa la telemetría y los eventos Sysmon ocurridos entre su inicio y su fin.</p>
                    ${data.sessions.map(s => `
                    <div class="p-3.5 rounded-xl border ${s.in_progress ? 'border-amber-500/50 bg-amber-500/5' : 'border-slate-800 bg-slate-950/70'} flex flex-wrap justify-between items-center gap-3">
                        <div class="space-y-1">
                            <p class="text-sm flex items-center gap-1.5 flex-wrap">
                                <span class="font-mono text-xs px-1.5 py-0.5 rounded bg-slate-800 text-slate-300">#${esc(s.id)}</span>
                                <span class="text-white font-semibold">${fmtTime(s.started_at, true)}</span>
                                <span class="text-slate-500">→</span>
                                ${s.in_progress ? '<span class="text-amber-300 font-semibold">en curso</span>' : `<span class="text-slate-200">${fmtTime(s.ended_at)}</span>`}
                                ${s.remote_id && s.remote_id !== 'N/A' ? `<span class="px-2 py-0.5 rounded-full text-[10px] font-mono bg-sky-500/15 text-sky-300 border border-sky-500/30">Peer ID: ${esc(s.remote_id)}</span>` : ''}
                                ${s.end_reason === 'pérdida de señal' ? '<span class="px-2 py-0.5 rounded-full text-[10px] bg-rose-500/15 text-rose-300 border border-rose-500/30">cerrada por pérdida de señal</span>' : ''}
                            </p>
                            <p class="text-slate-400">Duración: <span class="text-sky-300 font-medium">${fmtDur(s.duration_seconds)}</span>
                                · Registros: <span class="text-slate-200">${esc(s.samples)}</span>
                                · Sysmon: <span class="text-emerald-300">${esc(s.sysmon_count)}</span>
                                · Inactividad máx.: <span class="${s.max_idle_seconds >= 60 ? 'text-rose-400 font-semibold' : 'text-emerald-400'}">${fmtDur(s.max_idle_seconds)}</span></p>
                        </div>
                        <button data-action="session-events" data-client="${esc(clientId)}" data-session="${esc(s.id)}" class="text-xs px-3 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 font-medium transition">Ver eventos →</button>
                    </div>`).join('')}`;
            }

            async function viewSessionEvents(clientId, sessionId) {
                const content = document.getElementById('sessionsContent');
                content.innerHTML = '<p class="text-slate-400">Cargando eventos correlacionados…</p>';
                const res = await apiFetch('/api/v1/dashboard/sessions/' + encodeURIComponent(clientId) + '/' + encodeURIComponent(sessionId) + '/events');
                const data = await res.json();
                const back = `<button data-action="sessions" data-client="${esc(clientId)}" class="inline-flex items-center gap-1 text-sky-300 hover:text-sky-200 mb-2 font-medium">← Volver a las sesiones</button>`;
                if (!data.events || data.events.length === 0) {
                    content.innerHTML = back + '<p class="text-slate-400 py-6 text-center">Sin eventos registrados en esta sesión.</p>';
                    return;
                }
                let lastWin = null;
                const rows = [];
                for (const e of data.events) {
                    if (e.foreground_window !== lastWin) {
                        rows.push(`<div class="p-2.5 rounded-xl bg-slate-950/70 border border-slate-800"><span class="font-mono text-slate-500">[${fmtTime(e.timestamp_utc)}]</span> <span class="text-slate-400">Ventana:</span> <span class="text-sky-300 font-mono">${esc(e.foreground_window)}</span></div>`);
                        lastWin = e.foreground_window;
                    }
                    if (e.is_idle) rows.push(`<div class="p-2.5 rounded-xl bg-rose-500/5 border border-rose-500/30"><span class="font-mono text-slate-500">[${fmtTime(e.timestamp_utc)}]</span> <span class="text-rose-300 font-semibold">Inactividad: ${fmtDur(e.idle_seconds)}</span></div>`);
                    for (const s of (e.sysmon_events || [])) {
                        rows.push(`<div class="p-2.5 rounded-xl bg-emerald-500/5 border border-emerald-500/30"><span class="font-mono text-slate-500">[${fmtTime(e.timestamp_utc)}]</span> <span class="px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-300 font-mono">Sysmon EID ${esc(s.event_id)}</span> <span class="text-slate-200 font-mono">${esc(s.summary)}</span></div>`);
                    }
                }
                const s = data.session;
                content.innerHTML = back + `
                    <p class="text-slate-300 mb-2">Sesión <span class="font-mono text-amber-300">#${esc(s.id)}</span>: ${fmtTime(s.started_at, true)} → ${s.ended_at ? fmtTime(s.ended_at) : 'en curso'} · <strong>${data.events.length}</strong> registros correlacionados</p>
                    ${rows.join('')}`;
            }

            async function viewScreenshots(clientId) {
                document.getElementById('modalTitle').textContent = 'Galería de capturas · ' + clientId;
                const gallery = document.getElementById('modalGallery');
                gallery.innerHTML = '<p class="text-slate-400 col-span-full">Cargando capturas…</p>';
                document.getElementById('screenshotModal').classList.remove('hidden');

                const res = await apiFetch('/api/v1/dashboard/screenshots/' + encodeURIComponent(clientId));
                if (!res.ok) {
                    const err = await res.json().catch(() => ({}));
                    gallery.innerHTML = `<p class="text-rose-400 col-span-full">${esc(err.detail || 'Acceso denegado.')}</p>`;
                    return;
                }
                const data = await res.json();
                if (!data.screenshots || data.screenshots.length === 0) {
                    gallery.innerHTML = '<p class="text-slate-400 col-span-full py-8 text-center">No hay capturas registradas para esta estación.</p>';
                    return;
                }
                gallery.innerHTML = data.screenshots.map(s => {
                    const imgUrl = `/api/v1/screenshot/download/${encodeURIComponent(s.filename)}`;
                    const intactBadge = s.sha256
                        ? (s.file_intact === false
                            ? `<span class="px-2 py-0.5 rounded-full text-[10px] font-bold bg-rose-500/20 text-rose-300 border border-rose-500/40">✗ ALTERADA</span>`
                            : `<span class="px-2 py-0.5 rounded-full text-[10px] font-semibold bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">✓ SHA-256 íntegra</span>`)
                        : '';
                    return `
                    <div class="bg-slate-950/80 border border-slate-800 p-3 rounded-xl space-y-2 hover:border-slate-700 transition">
                        <button type="button" data-action="lightbox" data-src="${esc(imgUrl)}" data-meta="${esc(s.timestamp_utc + ' · ' + (s.requested_by || s.trigger_mode) + ' · ' + (s.window_title || ''))}" data-hash="${esc(s.sha256 ? 'SHA-256: ' + s.sha256 : '')}" class="block w-full overflow-hidden rounded-lg border border-slate-800 focus:outline-none">
                            <img src="${esc(imgUrl)}" class="w-full h-48 object-cover hover:scale-[1.03] transition duration-200" loading="lazy" />
                        </button>
                        <div class="flex justify-between items-center gap-2 flex-wrap">
                            <span class="text-[11px] font-mono text-slate-400">${fmtTime(s.timestamp_utc, true)}${s.requested_by ? ' · ' + esc(s.requested_by) : ''}</span>
                            ${intactBadge}
                        </div>
                        ${s.reason ? `<p class="text-xs text-amber-200/90 bg-amber-500/10 border border-amber-500/20 rounded-lg px-2.5 py-1.5"><strong>Motivo:</strong> ${esc(s.reason)}</p>` : ''}
                        ${s.sha256 ? `<p class="text-[10px] font-mono text-slate-500 truncate" title="${esc(s.sha256)}">SHA-256: ${esc(s.sha256.slice(0, 24))}…</p>` : ''}
                        <p class="text-[11px] font-mono text-sky-400 truncate" title="${esc(s.window_title)}">${esc(s.window_title)}</p>
                    </div>`;
                }).join('');
            }

            function openLightbox(src, meta, hash) {
                document.getElementById('lightboxImg').src = src;
                document.getElementById('lightboxMeta').textContent = meta || '';
                document.getElementById('lightboxHash').textContent = hash || '';
                document.getElementById('lightboxModal').classList.remove('hidden');
            }

            async function viewTimeline(clientId, resetFilters = true) {
                TIMELINE_CLIENT = clientId;
                if (resetFilters) {
                    document.getElementById('tlSince').value = '';
                    document.getElementById('tlUntil').value = '';
                }
                document.getElementById('timelineTitle').textContent = 'Timeline Forense · ' + clientId;
                const content = document.getElementById('timelineContent');
                content.innerHTML = '<p class="text-slate-400">Cargando eventos…</p>';
                document.getElementById('timelineModal').classList.remove('hidden');

                const qs = new URLSearchParams();
                const sVal = document.getElementById('tlSince').value;
                const uVal = document.getElementById('tlUntil').value;
                if (sVal) qs.set('since', new Date(sVal).toISOString());
                if (uVal) qs.set('until', new Date(uVal).toISOString());
                const url = '/api/v1/dashboard/timeline/' + encodeURIComponent(clientId) + (qs.toString() ? '?' + qs.toString() : '');

                const res = await apiFetch(url);
                const data = await res.json();
                if (!data.timeline || data.timeline.length === 0) {
                    content.innerHTML = '<p class="text-slate-400 py-6 text-center">No hay eventos en el rango seleccionado.</p>';
                    return;
                }
                content.innerHTML = data.timeline.map(t => `
                    <div class="p-2.5 rounded-xl border ${t.is_remote_active ? 'border-amber-500/35 bg-amber-500/5' : 'border-slate-800 bg-slate-950/70'} flex justify-between items-center gap-3">
                        <div class="min-w-0">
                            <span class="text-slate-500 font-mono">[${esc(timeOf(t.timestamp_utc))}]</span>
                            <span class="ml-1 ${t.is_remote_active ? 'text-amber-300 font-semibold' : 'text-slate-300'}">
                                ${t.is_remote_active ? 'SESIÓN REMOTA' : 'LOCAL'}
                            </span>
                            ${t.session_id ? `<span class="font-mono text-[11px] text-amber-400/90 ml-1">#${esc(t.session_id)}</span>` : ''}
                            <span class="text-slate-600 mx-1">·</span>
                            <span class="text-sky-300 font-mono">${esc(t.foreground_window)}</span>
                        </div>
                        <div class="text-right whitespace-nowrap font-mono">
                            <span class="${t.is_idle ? 'text-rose-400 font-semibold' : 'text-emerald-400'}">${esc(t.idle_seconds)}s</span>
                        </div>
                    </div>
                `).join('');
            }

            async function openAuditModal() {
                document.getElementById('auditModal').classList.remove('hidden');
                await verifyAudit();
            }

            async function verifyAudit() {
                const st = document.getElementById('auditStatus');
                const content = document.getElementById('auditContent');
                st.className = 'p-3.5 rounded-xl bg-slate-950 border border-slate-800 text-xs text-slate-300';
                st.textContent = 'Verificando integridad criptográfica SHA-256…';
                content.innerHTML = '<p class="text-slate-400">Cargando bitácora…</p>';
                try {
                    const [vRes, aRes] = await Promise.all([
                        apiFetch('/api/v1/dashboard/audit/verify'),
                        apiFetch('/api/v1/dashboard/audit?limit=100')
                    ]);
                    const v = await vRes.json();
                    const a = await aRes.json();
                    if (v.valid) {
                        st.className = 'p-3.5 rounded-xl bg-emerald-500/10 border border-emerald-500/40 text-xs text-emerald-200 flex flex-wrap justify-between items-center gap-2';
                        st.innerHTML = `<span><strong>✓ CADENA ÍNTEGRA</strong> · ${esc(v.total_entries)} registros verificados sin alteraciones</span><span class="font-mono text-[11px] text-emerald-300">HEAD: ${esc((v.head_hash || '').slice(0, 24))}…</span>`;
                    } else {
                        st.className = 'p-3.5 rounded-xl bg-rose-500/15 border border-rose-500/60 text-xs text-rose-200';
                        st.innerHTML = `<strong>✗ INTEGRIDAD COMPROMETIDA</strong> en registro #${esc(v.broken_at_id)}: ${esc(v.reason)}`;
                    }
                    if (!a.entries || a.entries.length === 0) {
                        content.innerHTML = '<p class="text-slate-400 py-6 text-center">Aún no hay eventos en la bitácora forense.</p>';
                        return;
                    }
                    content.innerHTML = a.entries.map(e => `
                        <div class="p-3 rounded-xl border border-slate-800 bg-slate-950/75 space-y-1">
                            <div class="flex justify-between gap-2 flex-wrap items-center">
                                <span class="flex items-center gap-1.5 flex-wrap">
                                    <span class="font-mono text-slate-500">#${esc(e.id)}</span>
                                    <span class="font-mono text-slate-400">[${fmtTime(e.timestamp_utc, true)}]</span>
                                    <span class="px-2 py-0.5 rounded-md bg-amber-500/15 text-amber-300 border border-amber-500/30 font-semibold">${esc(e.action)}</span>
                                    <span class="text-white font-semibold">${esc(e.target)}</span>
                                    <span class="text-slate-400">por ${esc(e.actor)}</span>
                                </span>
                                <span class="font-mono text-[10px] text-emerald-400 bg-emerald-500/10 px-2 py-0.5 rounded">${esc((e.entry_hash || '').slice(0, 18))}…</span>
                            </div>
                            <p class="text-slate-300 font-mono text-[11px] break-all">${esc(e.detail)}</p>
                        </div>
                    `).join('');
                } catch(e) {
                    st.textContent = 'Error consultando la bitácora.';
                }
            }

            function closeModal(modalId) {
                document.getElementById(modalId).classList.add('hidden');
            }

            function closeAllModals() {
                ['lightboxModal', 'captureModal', 'screenshotModal', 'timelineModal', 'sessionsModal', 'auditModal'].forEach(closeModal);
            }

            // Delegación de eventos (cero onclick en línea con datos del cliente)
            document.addEventListener('click', (ev) => {
                if (ev.target.dataset && ev.target.dataset.backdrop) {
                    return closeModal(ev.target.dataset.backdrop);
                }
                const btn = ev.target.closest('button');
                if (!btn) return;
                if (btn.dataset.close) return closeModal(btn.dataset.close);
                if (btn.dataset.preset) {
                    document.getElementById('captureReasonInput').value = btn.dataset.preset;
                    updateCaptureCounter();
                    return;
                }
                if (btn.dataset.filter) {
                    ACTIVE_FILTER = btn.dataset.filter;
                    document.querySelectorAll('#filterBar .filter-pill').forEach(p =>
                        p.setAttribute('aria-pressed', String(p.dataset.filter === ACTIVE_FILTER)));
                    return renderClients();
                }
                const action = btn.dataset.action;
                if (action === 'telegram-test') return testTelegram();
                if (action === 'audit-modal') return openAuditModal();
                if (action === 'audit-verify') return verifyAudit();
                if (action === 'capture-submit') return submitCaptureOrder();
                if (action === 'manual-refresh') { fetchSummary(); showToast('Panel actualizado.', 'info'); return; }
                if (action === 'toggle-pause') {
                    AUTO_PAUSED = !AUTO_PAUSED;
                    btn.textContent = AUTO_PAUSED ? 'Reanudar' : 'Pausar';
                    document.getElementById('syncText').textContent = AUTO_PAUSED ? 'Pausado' : 'En vivo';
                    return;
                }
                if (action === 'lightbox') return openLightbox(btn.dataset.src, btn.dataset.meta, btn.dataset.hash);
                if (action === 'timeline-filter' && TIMELINE_CLIENT) return viewTimeline(TIMELINE_CLIENT, false);
                if (action === 'timeline-reset' && TIMELINE_CLIENT) return viewTimeline(TIMELINE_CLIENT, true);

                const clientId = btn.dataset.client;
                if (!clientId) return;
                if (action === 'capture') openCaptureModal(clientId);
                else if (action === 'gallery') viewScreenshots(clientId);
                else if (action === 'timeline') viewTimeline(clientId, true);
                else if (action === 'sessions') viewSessions(clientId);
                else if (action === 'session-events') viewSessionEvents(clientId, btn.dataset.session);
            });

            document.getElementById('searchInput').addEventListener('input', (ev) => {
                SEARCH_QUERY = ev.target.value;
                renderClients();
            });
            document.getElementById('captureReasonInput').addEventListener('input', updateCaptureCounter);
            document.addEventListener('keydown', (ev) => {
                if (ev.key === 'Escape') closeAllModals();
            });

            setInterval(() => { if (!AUTO_PAUSED) fetchSummary(); }, 3000);
            fetchSummary();
        </script>
    </body>
    </html>
    """.replace("__MIN_REASON_LENGTH__", str(MIN_REASON_LENGTH))


@app.get("/", response_class=HTMLResponse)
def index_dashboard(user: DashboardUser = Depends(require_permission("view_dashboard"))):
    return DASHBOARD_HTML

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
