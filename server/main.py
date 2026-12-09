"""
API Backend de Ingestión y Servidor del Dashboard de Supervisión
Tracking and Analyzing Remote Desktop Connection Logs using RustDesk
Linux Debian 12 / FastAPI
"""

import os
import re
import html
import time
import uuid
import queue
import sqlite3
import shutil
import json
import secrets
import threading
import urllib.request
from contextlib import asynccontextmanager
from datetime import datetime, timezone, timedelta
from typing import Optional, List

from fastapi import FastAPI, Header, HTTPException, UploadFile, File, Form, Depends
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel, Field

# Inicialización de directorios
DATA_DIR = os.getenv("DATA_DIR", "./data")
SCREENSHOTS_DIR = os.getenv("SCREENSHOTS_DIR", "./screenshots")
DB_PATH = os.path.join(DATA_DIR, "telemetry_audit.db")

os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(SCREENSHOTS_DIR, exist_ok=True)

EXPECTED_TOKEN = os.getenv("API_TOKEN", "SECRET_TOKEN_UPT_2026")

# Credenciales del Dashboard (HTTP Basic). Si no se definen, se genera una
# contraseña aleatoria en cada arranque y se muestra en los logs del contenedor.
DASHBOARD_USER = os.getenv("DASHBOARD_USER", "supervisor")
DASHBOARD_PASSWORD = os.getenv("DASHBOARD_PASSWORD", "")
if not DASHBOARD_PASSWORD:
    DASHBOARD_PASSWORD = secrets.token_urlsafe(12)
    print(
        f"[AVISO] DASHBOARD_PASSWORD no definido. Contraseña temporal del usuario "
        f"'{DASHBOARD_USER}': {DASHBOARD_PASSWORD}",
        flush=True,
    )

# Identificadores permitidos: solo letras, dígitos, guion y guion bajo.
# Evita path traversal al construir nombres de archivo con el client_id.
CLIENT_ID_PATTERN = r"^[A-Za-z0-9_-]{1,64}$"
CLIENT_ID_RE = re.compile(CLIENT_ID_PATTERN)
SCREENSHOT_FILENAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}\.jpg$")
MIN_REASON_LENGTH = 10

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
# 1. Base de Datos SQLite
# ----------------------------------------------------------------------
def _ensure_column(cursor, table: str, column: str, col_type: str):
    """Agrega una columna si no existe (migración de bases de datos antiguas)."""
    cursor.execute(f"PRAGMA table_info({table})")
    if column not in [row[1] for row in cursor.fetchall()]:
        cursor.execute(f"ALTER TABLE {table} ADD COLUMN {column} {col_type}")


def init_db():
    conn = sqlite3.connect(DB_PATH)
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

    # Capturas de pantalla registradas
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

    # Correlación: cada registro de telemetría queda vinculado a su sesión remota
    _ensure_column(cursor, "telemetry_logs", "session_id", "INTEGER")

    cursor.execute("CREATE INDEX IF NOT EXISTS idx_telemetry_client ON telemetry_logs(client_id, id)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_telemetry_session ON telemetry_logs(session_id)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_sessions_client ON remote_sessions(client_id, id)")

    conn.commit()
    conn.close()

init_db()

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
    if remote and not open_id:
        cursor.execute(
            "INSERT INTO remote_sessions (client_id, started_at, last_event_at) VALUES (?, ?, ?)",
            (cid, ts.isoformat(), ts.isoformat()),
        )
        open_id = cursor.lastrowid
        idle_alerted = 0
        notify(f"🟠 <b>{h(cid)}</b> inició una sesión remota de RustDesk a las {fmt_local(ts)}.{tag}")
    elif not remote and open_id:
        duration = close_session(cursor, open_id, ts, "fin de sesión")
        notify(f"⚪ <b>{h(cid)}</b> terminó la sesión remota a las {fmt_local(ts)} (duración: {fmt_duration(duration)}).{tag}")
        open_id = None

    session_id = open_id if remote else None
    if session_id:
        cursor.execute(
            """UPDATE remote_sessions
               SET last_event_at = ?, max_idle_seconds = MAX(max_idle_seconds, ?),
                   samples = samples + 1, sysmon_count = sysmon_count + ?
               WHERE id = ?""",
            (ts.isoformat(), p.idle_seconds, len(p.sysmon_events or []), session_id),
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
        conn = sqlite3.connect(DB_PATH)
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
                close_session(cursor, open_id, parse_ts(last_payload) or seen or now, "pérdida de señal")
                msg += " La sesión remota abierta se cerró por pérdida de señal."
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
    conn = sqlite3.connect(DB_PATH)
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
    conn = sqlite3.connect(DB_PATH)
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


app = FastAPI(title="RustDesk Telemetry & Audit API", version="1.2.0", lifespan=lifespan)

# ----------------------------------------------------------------------
# 2. Esquemas Pydantic y Seguridad
# ----------------------------------------------------------------------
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


def verify_dashboard(credentials: HTTPBasicCredentials = Depends(basic_auth)) -> str:
    """Autenticación del supervisor en el Dashboard (HTTP Basic)."""
    ok_user = secrets.compare_digest(credentials.username.encode(), DASHBOARD_USER.encode())
    ok_pass = secrets.compare_digest(credentials.password.encode(), DASHBOARD_PASSWORD.encode())
    if not (ok_user and ok_pass):
        raise HTTPException(
            status_code=401,
            detail="Credenciales inválidas.",
            headers={"WWW-Authenticate": 'Basic realm="RustDesk Audit Dashboard"'},
        )
    return credentials.username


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
    conn = sqlite3.connect(DB_PATH)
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

    with open(file_path, "wb") as buffer:
        shutil.copyfileobj(file.file, buffer)

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
    INSERT INTO screenshots (client_id, filename, timestamp_utc, trigger_mode, window_title, reason, requested_by)
    VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (client_id, filename, timestamp_utc, trigger, window_title, reason[:300], requested_by[:64]))
    conn.commit()
    conn.close()

    return {"status": "saved", "filename": filename}

# ----------------------------------------------------------------------
# 4. Endpoints del Dashboard y Forense (requieren login del supervisor)
# ----------------------------------------------------------------------
@app.get("/api/v1/screenshot/download/{filename}")
def download_screenshot(filename: str, user: str = Depends(verify_dashboard)):
    if not SCREENSHOT_FILENAME_RE.match(filename):
        raise HTTPException(status_code=400, detail="Nombre de archivo inválido.")
    file_path = os.path.join(SCREENSHOTS_DIR, filename)
    if os.path.isfile(file_path):
        return FileResponse(file_path, media_type="image/jpeg")
    raise HTTPException(status_code=404, detail="Captura no encontrada")

@app.get("/api/v1/dashboard/summary")
def get_dashboard_summary(user: str = Depends(verify_dashboard)):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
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
    return {"clients": clients, "telegram_enabled": telegram_enabled(), "offline_after_seconds": OFFLINE_AFTER_SECONDS}

@app.post("/api/v1/dashboard/request-screenshot/{client_id}")
def trigger_screenshot_order(client_id: str, body: ScreenshotRequest, user: str = Depends(verify_dashboard)):
    validate_client_id(client_id)
    reason = body.reason.strip()
    if len(reason) < MIN_REASON_LENGTH:
        raise HTTPException(status_code=422, detail=f"El motivo debe tener al menos {MIN_REASON_LENGTH} caracteres.")

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
    INSERT INTO pending_commands (client_id, request_screenshot, reason, requested_by, requested_at)
    VALUES (?, 1, ?, ?, ?)
    ON CONFLICT(client_id) DO UPDATE SET
        request_screenshot = 1,
        reason = excluded.reason,
        requested_by = excluded.requested_by,
        requested_at = excluded.requested_at
    """, (client_id, reason, user, datetime.now(timezone.utc).isoformat()))
    conn.commit()
    conn.close()
    notify(f"📸 <b>{h(user)}</b> solicitó una captura de <b>{h(client_id)}</b>.\nMotivo: {h(reason)}")
    return {"status": "order_queued", "client_id": client_id}

@app.get("/api/v1/dashboard/screenshots/{client_id}")
def get_client_screenshots(client_id: str, user: str = Depends(verify_dashboard)):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("""
    SELECT * FROM screenshots
    WHERE client_id = ?
    ORDER BY id DESC LIMIT 20
    """, (client_id,))
    rows = cursor.fetchall()
    results = [dict(r) for r in rows]
    conn.close()
    return {"screenshots": results}

@app.get("/api/v1/dashboard/timeline/{client_id}")
def get_client_timeline(client_id: str, limit: int = 50, user: str = Depends(verify_dashboard)):
    """Retorna la reconstrucción cronológica forense de la estación."""
    limit = max(1, min(limit, 500))
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("""
    SELECT id, timestamp_utc, idle_seconds, is_idle, foreground_window, is_remote_active, cpu_percent, ram_percent, sysmon_json, session_id
    FROM telemetry_logs
    WHERE client_id = ?
    ORDER BY id DESC LIMIT ?
    """, (client_id, limit))
    rows = cursor.fetchall()
    timeline = []
    for r in rows:
        item = dict(r)
        item["sysmon_events"] = json.loads(item["sysmon_json"]) if item.get("sysmon_json") else []
        timeline.append(item)
    conn.close()
    return {"timeline": timeline}

@app.get("/api/v1/dashboard/sessions/{client_id}")
def get_client_sessions(client_id: str, limit: int = 20, user: str = Depends(verify_dashboard)):
    """Sesiones remotas de RustDesk de la estación, de la más reciente a la más antigua."""
    limit = max(1, min(limit, 200))
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("""
    SELECT id, client_id, started_at, ended_at, last_event_at, end_reason, max_idle_seconds, samples, sysmon_count
    FROM remote_sessions WHERE client_id = ? ORDER BY id DESC LIMIT ?
    """, (client_id, limit))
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
def get_session_events(client_id: str, session_id: int, user: str = Depends(verify_dashboard)):
    """
    Correlación E_i ∈ S_k: registros de telemetría y eventos de Sysmon de la estación
    ocurridos dentro de la sesión remota indicada, en orden cronológico.
    """
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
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

@app.post("/api/v1/dashboard/telegram/test")
def telegram_test(user: str = Depends(verify_dashboard)):
    """Envía un mensaje de prueba para comprobar la configuración del bot."""
    if not telegram_enabled():
        return {"enabled": False, "detail": "Faltan TELEGRAM_BOT_TOKEN o TELEGRAM_CHAT_ID en server/.env."}
    notify(f"✅ Prueba de conexión enviada por <b>{h(user)}</b> desde el dashboard ({fmt_local(utcnow())}).")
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
        <title>RustDesk Telemetry & Audit Dashboard</title>
        <script src="https://cdn.tailwindcss.com"></script>
    </head>
    <body class="bg-slate-900 text-slate-100 min-h-screen p-6">
        <header class="max-w-7xl mx-auto mb-8 border-b border-slate-700 pb-4 flex justify-between items-center">
            <div>
                <h1 class="text-2xl font-bold text-sky-400">RustDesk Telemetry & Audit Engine</h1>
                <p class="text-sm text-slate-400">Sistemas Operativos II - Universidad Privada de Tacna</p>
            </div>
            <div class="text-right flex flex-wrap gap-2 justify-end items-center">
                <span class="inline-flex items-center px-3 py-1 rounded-full text-xs font-medium bg-emerald-900 text-emerald-300">
                    Servidor Linux Debian 12 (Activo)
                </span>
                <span id="telegramBadge" class="inline-flex items-center px-3 py-1 rounded-full text-xs font-medium bg-slate-700 text-slate-300">
                    Telegram: …
                </span>
                <button id="telegramTest" data-action="telegram-test" class="hidden text-xs px-3 py-1 rounded-full border border-sky-700 text-sky-300 hover:bg-sky-900/40">
                    Probar Telegram
                </button>
            </div>
        </header>

        <main class="max-w-7xl mx-auto space-y-6">
            <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6" id="clientsGrid">
                <div class="p-6 bg-slate-800 rounded-lg text-center text-slate-400 col-span-full">Cargando estaciones de trabajo...</div>
            </div>

            <!-- Modal de Galería de Capturas -->
            <div id="screenshotModal" class="hidden fixed inset-0 bg-black/80 flex items-center justify-center p-4 z-50">
                <div class="bg-slate-800 rounded-lg max-w-4xl w-full p-6 space-y-4 max-h-[90vh] overflow-y-auto">
                    <div class="flex justify-between items-center border-b border-slate-700 pb-2">
                        <h3 class="text-lg font-bold text-sky-300" id="modalTitle">Capturas de Pantalla</h3>
                        <button data-close="screenshotModal" class="text-slate-400 hover:text-white">&times; Cerrar</button>
                    </div>
                    <div id="modalGallery" class="grid grid-cols-1 md:grid-cols-2 gap-4"></div>
                </div>
            </div>

            <!-- Modal de Línea de Tiempo Forense -->
            <div id="timelineModal" class="hidden fixed inset-0 bg-black/80 flex items-center justify-center p-4 z-50">
                <div class="bg-slate-800 rounded-lg max-w-4xl w-full p-6 space-y-4 max-h-[90vh] overflow-y-auto">
                    <div class="flex justify-between items-center border-b border-slate-700 pb-2">
                        <h3 class="text-lg font-bold text-emerald-300" id="timelineTitle">Línea de Tiempo Forense</h3>
                        <button data-close="timelineModal" class="text-slate-400 hover:text-white">&times; Cerrar</button>
                    </div>
                    <div id="timelineContent" class="space-y-2 text-xs"></div>
                </div>
            </div>

            <!-- Modal de Sesiones Remotas y eventos correlacionados -->
            <div id="sessionsModal" class="hidden fixed inset-0 bg-black/80 flex items-center justify-center p-4 z-50">
                <div class="bg-slate-800 rounded-lg max-w-4xl w-full p-6 space-y-4 max-h-[90vh] overflow-y-auto">
                    <div class="flex justify-between items-center border-b border-slate-700 pb-2 gap-3">
                        <h3 class="text-lg font-bold text-amber-300" id="sessionsTitle">Sesiones remotas</h3>
                        <button data-close="sessionsModal" class="text-slate-400 hover:text-white">&times; Cerrar</button>
                    </div>
                    <div id="sessionsContent" class="space-y-2 text-xs"></div>
                </div>
            </div>
        </main>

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

            // Hora local del navegador y duraciones legibles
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

            const STATUS = {
                offline: ['Sin señal', 'bg-rose-900 text-rose-300'],
                remote:  ['Sesión Remota Activa', 'bg-amber-900 text-amber-300'],
                idle:    ['Inactiva', 'bg-slate-600 text-slate-200'],
                online:  ['En línea', 'bg-emerald-900 text-emerald-300']
            };

            async function fetchSummary() {
                try {
                    const res = await apiFetch('/api/v1/dashboard/summary');
                    if (!res.ok) throw new Error('HTTP ' + res.status);
                    const data = await res.json();
                    renderClients(data.clients);
                    const badge = document.getElementById('telegramBadge');
                    badge.textContent = data.telegram_enabled ? 'Telegram: activo' : 'Telegram: desactivado';
                    badge.className = 'inline-flex items-center px-3 py-1 rounded-full text-xs font-medium ' +
                        (data.telegram_enabled ? 'bg-sky-900 text-sky-300' : 'bg-slate-700 text-slate-400');
                    document.getElementById('telegramTest').classList.toggle('hidden', !data.telegram_enabled);
                } catch(e) {
                    console.error("Error al obtener telemetría:", e);
                }
            }

            async function testTelegram() {
                try {
                    const res = await apiFetch('/api/v1/dashboard/telegram/test', { method: 'POST' });
                    const data = await res.json();
                    alert(data.detail);
                } catch(e) {
                    alert('No se pudo contactar al servidor.');
                }
            }

            function renderClients(clients) {
                const grid = document.getElementById('clientsGrid');
                if(!clients || clients.length === 0) {
                    grid.innerHTML = '<div class="p-6 bg-slate-800 rounded-lg text-slate-400 col-span-full text-center">Esperando conexión de clientes Windows...</div>';
                    return;
                }
                grid.innerHTML = clients.map(c => {
                    const [label, cls] = STATUS[c.status] || STATUS.online;
                    const offline = c.status === 'offline';
                    let note = '';
                    if (offline) note = `<p class="text-rose-300">Último reporte: ${c.last_seen_server ? fmtTime(c.last_seen_server, true) + ' (hace ' + fmtDur(c.seconds_since_seen) + ')' : 'desconocido'}</p>`;
                    else if (c.status === 'remote' && c.session_started) note = `<p class="text-amber-300">Sesión remota desde ${fmtTime(c.session_started)}</p>`;
                    return `
                    <div class="bg-slate-800 rounded-xl p-5 border ${offline ? 'border-rose-900/60' : 'border-slate-700'} space-y-4 shadow-lg">
                        <div class="flex justify-between items-start gap-2">
                            <div class="${offline ? 'opacity-60' : ''}">
                                <h2 class="font-bold text-lg text-white">${esc(c.client_id)}</h2>
                                <p class="text-xs text-slate-400">${esc(c.student_name)}</p>
                            </div>
                            <span class="px-2 py-1 rounded text-xs font-semibold whitespace-nowrap ${cls}">${label}</span>
                        </div>

                        <div class="text-xs space-y-1 bg-slate-900/60 p-3 rounded-lg">
                            ${note}
                            <div class="${offline ? 'opacity-50' : ''} space-y-1">
                            <p><span class="text-slate-400">Ventana activa:</span> <span class="font-mono text-sky-300 truncate block">${esc(c.foreground_window)}</span></p>
                            <p><span class="text-slate-400">Inactividad:</span> <span class="${c.is_idle ? 'text-rose-400 font-bold' : 'text-emerald-400'}">${esc(c.idle_seconds)}s ${c.is_idle ? '(Inactivo)' : ''}</span></p>
                            <p><span class="text-slate-400">CPU / RAM:</span> ${esc(c.cpu_percent)}% / ${esc(c.ram_percent)}%</p>
                            </div>
                        </div>

                        <div class="grid grid-cols-4 gap-2 pt-2">
                            <button data-action="capture" data-client="${esc(c.client_id)}" class="bg-sky-600 hover:bg-sky-500 text-white text-[11px] py-2 px-2 rounded-lg transition font-medium">
                                Captura
                            </button>
                            <button data-action="gallery" data-client="${esc(c.client_id)}" class="bg-slate-700 hover:bg-slate-600 text-slate-200 text-[11px] py-2 px-2 rounded-lg transition">
                                Galería
                            </button>
                            <button data-action="timeline" data-client="${esc(c.client_id)}" class="bg-emerald-700 hover:bg-emerald-600 text-white text-[11px] py-2 px-2 rounded-lg transition">
                                Timeline
                            </button>
                            <button data-action="sessions" data-client="${esc(c.client_id)}" class="bg-amber-700 hover:bg-amber-600 text-white text-[11px] py-2 px-2 rounded-lg transition">
                                Sesiones
                            </button>
                        </div>
                    </div>`;
                }).join('');
            }

            async function viewSessions(clientId) {
                document.getElementById('sessionsTitle').innerText = 'Sesiones remotas: ' + clientId;
                const content = document.getElementById('sessionsContent');
                content.innerHTML = '<p class="text-slate-400">Cargando sesiones...</p>';
                document.getElementById('sessionsModal').classList.remove('hidden');

                const res = await apiFetch('/api/v1/dashboard/sessions/' + encodeURIComponent(clientId));
                const data = await res.json();
                if (!data.sessions || data.sessions.length === 0) {
                    content.innerHTML = '<p class="text-slate-400">Esta estación todavía no tiene sesiones remotas registradas.</p>';
                    return;
                }
                content.innerHTML = `
                    <p class="text-slate-400 mb-2">Cada sesión agrupa la telemetría y los eventos de Sysmon ocurridos entre su inicio y su fin.</p>
                    ${data.sessions.map(s => `
                    <div class="p-3 rounded border ${s.in_progress ? 'border-amber-700' : 'border-slate-700'} bg-slate-900 flex flex-wrap justify-between items-center gap-3">
                        <div class="space-y-1">
                            <p class="text-sm"><span class="font-mono text-slate-400">#${esc(s.id)}</span>
                                <span class="text-white font-semibold">${fmtTime(s.started_at, true)}</span>
                                <span class="text-slate-400">→</span>
                                ${s.in_progress ? '<span class="text-amber-300 font-semibold">en curso</span>' : `<span class="text-white">${fmtTime(s.ended_at)}</span>`}
                                ${s.end_reason === 'pérdida de señal' ? '<span class="ml-1 px-1.5 py-0.5 rounded bg-rose-900 text-rose-300">cerrada por pérdida de señal</span>' : ''}
                            </p>
                            <p class="text-slate-400">Duración: <span class="text-sky-300">${fmtDur(s.duration_seconds)}</span>
                                · Registros: ${esc(s.samples)} · Eventos Sysmon: ${esc(s.sysmon_count)}
                                · Inactividad máx.: <span class="${s.max_idle_seconds >= 60 ? 'text-rose-400' : 'text-emerald-400'}">${fmtDur(s.max_idle_seconds)}</span></p>
                        </div>
                        <button data-action="session-events" data-client="${esc(clientId)}" data-session="${esc(s.id)}" class="text-[11px] px-3 py-2 rounded-lg bg-slate-700 hover:bg-slate-600 text-slate-100">Ver eventos</button>
                    </div>`).join('')}`;
            }

            async function viewSessionEvents(clientId, sessionId) {
                const content = document.getElementById('sessionsContent');
                content.innerHTML = '<p class="text-slate-400">Cargando eventos de la sesión...</p>';
                const res = await apiFetch('/api/v1/dashboard/sessions/' + encodeURIComponent(clientId) + '/' + encodeURIComponent(sessionId) + '/events');
                const data = await res.json();
                const back = `<button data-action="sessions" data-client="${esc(clientId)}" class="text-sky-300 hover:text-sky-200 mb-2">← Volver a las sesiones</button>`;
                if (!data.events || data.events.length === 0) {
                    content.innerHTML = back + '<p class="text-slate-400">Sin eventos registrados en esta sesión.</p>';
                    return;
                }
                // Solo se muestran los cambios de ventana, los picos de inactividad y los eventos de Sysmon
                let lastWin = null;
                const rows = [];
                for (const e of data.events) {
                    if (e.foreground_window !== lastWin) {
                        rows.push(`<div class="p-2 rounded bg-slate-900 border border-slate-700"><span class="font-mono text-slate-400">[${fmtTime(e.timestamp_utc)}]</span> <span class="text-slate-300">Ventana:</span> <span class="text-sky-300">${esc(e.foreground_window)}</span></div>`);
                        lastWin = e.foreground_window;
                    }
                    if (e.is_idle) rows.push(`<div class="p-2 rounded bg-slate-900 border border-rose-900/60"><span class="font-mono text-slate-400">[${fmtTime(e.timestamp_utc)}]</span> <span class="text-rose-400">Inactividad: ${fmtDur(e.idle_seconds)}</span></div>`);
                    for (const s of (e.sysmon_events || [])) {
                        rows.push(`<div class="p-2 rounded bg-slate-900 border border-emerald-900/60"><span class="font-mono text-slate-400">[${fmtTime(e.timestamp_utc)}]</span> <span class="text-emerald-300">Sysmon EID ${esc(s.event_id)}</span> <span class="text-slate-300">${esc(s.summary)}</span></div>`);
                    }
                }
                const s = data.session;
                content.innerHTML = back + `
                    <p class="text-slate-300 mb-2">Sesión <span class="font-mono">#${esc(s.id)}</span>: ${fmtTime(s.started_at, true)} → ${s.ended_at ? fmtTime(s.ended_at) : 'en curso'} · ${data.events.length} registros correlacionados</p>
                    ${rows.join('')}`;
            }

            async function requestScreenshot(clientId) {
                const reason = prompt(
                    'Captura bajo demanda (Ley N° 31572)\\n\\n' +
                    'Indique el motivo justificado de la captura para ' + clientId +
                    ' (mínimo ' + MIN_REASON_LENGTH + ' caracteres).\\n' +
                    'El trabajador verá un aviso en pantalla con este motivo.'
                );
                if (reason === null) return;
                if (reason.trim().length < MIN_REASON_LENGTH) {
                    alert('El motivo debe tener al menos ' + MIN_REASON_LENGTH + ' caracteres. No se envió la orden.');
                    return;
                }
                try {
                    const res = await apiFetch('/api/v1/dashboard/request-screenshot/' + encodeURIComponent(clientId), {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ reason: reason.trim() })
                    });
                    if (!res.ok) throw new Error('HTTP ' + res.status);
                    alert('Orden de captura enviada a ' + clientId + '. Se ejecutará en el próximo ciclo, solo dentro del horario laboral.');
                } catch(e) {
                    alert('Error enviando orden.');
                }
            }

            async function viewScreenshots(clientId) {
                document.getElementById('modalTitle').innerText = 'Capturas de ' + clientId;
                const gallery = document.getElementById('modalGallery');
                gallery.innerHTML = '<p class="text-slate-400 col-span-full">Cargando capturas...</p>';
                document.getElementById('screenshotModal').classList.remove('hidden');

                const res = await apiFetch('/api/v1/dashboard/screenshots/' + encodeURIComponent(clientId));
                const data = await res.json();
                if(!data.screenshots || data.screenshots.length === 0) {
                    gallery.innerHTML = '<p class="text-slate-400 col-span-full">No hay capturas registradas aún.</p>';
                    return;
                }
                gallery.innerHTML = data.screenshots.map(s => `
                    <div class="bg-slate-900 p-2 rounded-lg space-y-1">
                        <img src="/api/v1/screenshot/download/${encodeURIComponent(s.filename)}" class="w-full rounded h-48 object-cover border border-slate-700 hover:scale-105 transition" />
                        <p class="text-[10px] text-slate-400">${esc(s.timestamp_utc)} | ${esc(s.trigger_mode)}${s.requested_by ? ' | por ' + esc(s.requested_by) : ''}</p>
                        ${s.reason ? `<p class="text-[10px] text-amber-300">Motivo: ${esc(s.reason)}</p>` : ''}
                        <p class="text-[10px] text-sky-400 truncate">${esc(s.window_title)}</p>
                    </div>
                `).join('');
            }

            async function viewTimeline(clientId) {
                document.getElementById('timelineTitle').innerText = 'Timeline Forense: ' + clientId;
                const content = document.getElementById('timelineContent');
                content.innerHTML = '<p class="text-slate-400">Cargando eventos...</p>';
                document.getElementById('timelineModal').classList.remove('hidden');

                const res = await apiFetch('/api/v1/dashboard/timeline/' + encodeURIComponent(clientId));
                const data = await res.json();
                if(!data.timeline || data.timeline.length === 0) {
                    content.innerHTML = '<p class="text-slate-400">Sin eventos aún.</p>';
                    return;
                }
                content.innerHTML = data.timeline.map(t => `
                    <div class="p-2 rounded border border-slate-700 bg-slate-900 flex justify-between items-center">
                        <div>
                            <span class="text-slate-400 font-mono">[${esc(timeOf(t.timestamp_utc))}]</span>
                            <span class="${t.is_remote_active ? 'text-amber-400 font-bold' : 'text-slate-300'}">
                                ${t.is_remote_active ? 'SESIÓN REMOTA' : 'ACTIVIDAD LOCAL'}
                            </span>
                            ${t.session_id ? `<span class="font-mono text-amber-500/80">#${esc(t.session_id)}</span>` : ''}
                            - <span class="text-sky-300">${esc(t.foreground_window)}</span>
                        </div>
                        <div class="text-right">
                            <span class="${t.is_idle ? 'text-rose-400' : 'text-emerald-400'}">${esc(t.idle_seconds)}s inactivo</span>
                        </div>
                    </div>
                `).join('');
            }

            function closeModal(modalId) {
                document.getElementById(modalId).classList.add('hidden');
            }

            // Delegación de eventos: sin onclick en línea con datos del cliente.
            document.addEventListener('click', (ev) => {
                const btn = ev.target.closest('button');
                if (!btn) return;
                if (btn.dataset.close) return closeModal(btn.dataset.close);
                if (btn.dataset.action === 'telegram-test') return testTelegram();
                const clientId = btn.dataset.client;
                if (!clientId) return;
                if (btn.dataset.action === 'capture') requestScreenshot(clientId);
                else if (btn.dataset.action === 'gallery') viewScreenshots(clientId);
                else if (btn.dataset.action === 'timeline') viewTimeline(clientId);
                else if (btn.dataset.action === 'sessions') viewSessions(clientId);
                else if (btn.dataset.action === 'session-events') viewSessionEvents(clientId, btn.dataset.session);
            });

            setInterval(fetchSummary, 3000);
            fetchSummary();
        </script>
    </body>
    </html>
    """.replace("__MIN_REASON_LENGTH__", str(MIN_REASON_LENGTH))


@app.get("/", response_class=HTMLResponse)
def index_dashboard(user: str = Depends(verify_dashboard)):
    return DASHBOARD_HTML

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
