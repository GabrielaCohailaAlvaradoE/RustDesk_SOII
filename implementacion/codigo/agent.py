"""
Agente de Telemetría Robusto para Windows
Tracking and Analyzing Remote Desktop Connection Logs using RustDesk
Universidad Privada de Tacna - Sistemas Operativos II

Características:
1. Inactividad física mediante Win32 API (GetLastInputInfo).
2. Detección de sesión activa de RustDesk (%AppData%\\RustDesk\\log).
3. Extracción de eventos de Sysmon (EID 1: Procesos, EID 11: Archivos).
4. Módulo de captura de pantalla comprimida (JPEG) bajo demanda, con motivo
   obligatorio, aviso visible al trabajador y restricción de horario laboral
   (principio de proporcionalidad y desconexión digital, Ley N° 31572).
5. Buffer local SQLite (resistencia ante caídas de red o reinicios de Debian).
"""

import os
import re
import sys
import time
import json
import socket
import logging
import sqlite3
import threading
import configparser
import ctypes
import subprocess
from datetime import datetime, timezone, timedelta, time as dtime
from io import BytesIO

import requests
import psutil
from PIL import ImageGrab

# Carpeta del agente: junto al .exe (PyInstaller) o junto a este script.
# config.ini, el log y el búfer offline se buscan aquí, sin depender del
# directorio desde el que se lance (acceso directo, Programador de tareas, etc.).
BASE_DIR = os.path.dirname(sys.executable) if getattr(sys, "frozen", False) else os.path.dirname(os.path.abspath(__file__))

# Configuración de Logging
_log_handlers = [logging.FileHandler(os.path.join(BASE_DIR, "agent_activity.log"), encoding="utf-8")]
if sys.stdout is not None:  # En modo --windowed no hay consola
    _log_handlers.append(logging.StreamHandler(sys.stdout))
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=_log_handlers
)
logger = logging.getLogger("RustDeskAgent")

# ----------------------------------------------------------------------
# 1. API Win32: Inactividad y Foco de Ventana
# ----------------------------------------------------------------------
class LASTINPUTINFO(ctypes.Structure):
    _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]


def get_idle_seconds() -> float:
    """Calcula los segundos sin interacción física de mouse o teclado (resistente a wrap-around de 49 días)."""
    try:
        lii = LASTINPUTINFO()
        lii.cbSize = ctypes.sizeof(LASTINPUTINFO)
        if ctypes.windll.user32.GetLastInputInfo(ctypes.byref(lii)):
            now_tick32 = ctypes.windll.kernel32.GetTickCount64() & 0xFFFFFFFF
            millis = (now_tick32 - lii.dwTime) & 0xFFFFFFFF
            return max(0.0, millis / 1000.0)
    except Exception as e:
        logger.debug(f"Error en GetLastInputInfo: {e}")
    return 0.0


def get_foreground_window_title() -> str:
    """Obtiene el título de la ventana activa en primer plano."""
    try:
        hwnd = ctypes.windll.user32.GetForegroundWindow()
        length = ctypes.windll.user32.GetWindowTextLengthW(hwnd)
        if length > 0:
            buff = ctypes.create_unicode_buffer(length + 1)
            ctypes.windll.user32.GetWindowTextW(hwnd, buff, length + 1)
            return buff.value
    except Exception as e:
        logger.debug(f"Error en GetForegroundWindow: {e}")
    return "Sin foco / Escritorio"


# ----------------------------------------------------------------------
# 2. Extractor de Eventos de Sysmon (EID 1 y EID 11, sin duplicados)
# ----------------------------------------------------------------------
class SysmonCollector:
    """
    Lee únicamente eventos nuevos de Sysmon (EID 1: Creación de proceso,
    EID 11: Creación de archivo) llevando un cursor por RecordId para evitar
    duplicados y sobreconteo en las sesiones remotas.
    """
    def __init__(self):
        self.last_record_id: int = 0
        self._seeded: bool = False

    def collect(self, max_events: int = 10) -> list:
        events = []
        try:
            ps_script = (
                "$ev = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1,11} "
                f"-MaxEvents {max_events} -ErrorAction SilentlyContinue | "
                "Select-Object RecordId, Id, @{Name='Time';Expression={$_.TimeCreated.ToUniversalTime().ToString('o')}}, Message; "
                "if ($ev) { $ev | ConvertTo-Json -Compress }"
            )
            cmd = ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps_script]
            kwargs = {"capture_output": True, "text": True, "timeout": 4}
            if hasattr(subprocess, "CREATE_NO_WINDOW"):
                kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
            res = subprocess.run(cmd, **kwargs)
            if res.returncode == 0 and res.stdout.strip():
                raw_data = json.loads(res.stdout)
                if isinstance(raw_data, dict):
                    raw_data = [raw_data]
                # Ordenar del más antiguo al más reciente por RecordId
                raw_data.sort(key=lambda x: int(x.get("RecordId") or 0))
                if not self._seeded:
                    # Primera lectura: fijar cursor para no reenviar histórico previo al arranque
                    self._seeded = True
                    max_id = max((int(x.get("RecordId") or 0) for x in raw_data), default=0)
                    self.last_record_id = max_id
                    return []
                for item in raw_data:
                    rec_id = int(item.get("RecordId") or 0)
                    if rec_id <= self.last_record_id:
                        continue
                    self.last_record_id = rec_id
                    msg = item.get("Message", "") or ""
                    lines = [ln.strip() for ln in msg.splitlines() if ln.strip()]
                    # Construir resumen útil: tipo de evento + Image/TargetFilename si existe
                    header = lines[0] if lines else "Sysmon Event"
                    detail = next(
                        (ln for ln in lines[1:8] if ln.startswith(("Image:", "TargetFilename:", "CommandLine:"))),
                        ""
                    )
                    summary = f"{header} | {detail}" if detail else header
                    events.append({
                        "event_id": item.get("Id"),
                        "time": str(item.get("Time") or ""),
                        "summary": summary[:160],
                    })
        except Exception as e:
            logger.debug(f"Sysmon no disponible o error de lectura: {e}")
        return events


# ----------------------------------------------------------------------
# 3. Detector Incremental de Sesiones de RustDesk (usuario + servicio)
# ----------------------------------------------------------------------
_RD_START_MARKERS = (
    "connection established",
    "established",
    "login success",
    "new connection",
    "session started",
    "authenticated",
)
_RD_END_MARKERS = (
    "connection closed",
    "disconnected",
    "session ended",
    "close connection",
    "closed",
)
_RD_PEER_ID_RE = re.compile(r"\b(\d{9,10})\b")


class RustDeskSessionDetector:
    """
    Detecta sesiones activas de RustDesk combinando:
    1. Inspección en vivo de procesos hijos de RustDesk (--cm al recibir control
       remoto, --connect/--file-transfer al controlar) y sockets TCP ESTABLISHED
       hacia el relay hbbr (puerto 21117).
    2. Lectura incremental de logs en perfil de usuario, LocalSystem (RustDesk 1.5+),
       LocalService y ProgramData.
    """
    _IGNORE_DIRS = ("install", "check-hwcodec-config", "uninstall-")

    def __init__(self):
        self._log_active: bool = False
        self._live_active: bool = False
        self._remote_id: str = "N/A"
        self._last_log_entry: str = ""
        self._offsets: dict = {}

    @staticmethod
    def _candidate_log_dirs() -> list:
        dirs = []
        appdata = os.environ.get("APPDATA", "")
        if appdata:
            dirs.append(os.path.join(appdata, "RustDesk", "log"))
        sys_root = os.environ.get("SystemRoot", r"C:\Windows")
        dirs.append(os.path.join(sys_root, "System32", "config", "systemprofile", "AppData", "Roaming", "RustDesk", "log"))
        dirs.append(os.path.join(sys_root, "ServiceProfiles", "LocalService", "AppData", "Roaming", "RustDesk", "log"))
        prog_data = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
        dirs.append(os.path.join(prog_data, "RustDesk", "log"))
        return [d for d in dirs if os.path.isdir(d)]

    @classmethod
    def _find_recent_log_files(cls) -> list:
        files = []
        for base in cls._candidate_log_dirs():
            try:
                for root, _, names in os.walk(base):
                    low_root = root.lower()
                    if any(tag in low_root for tag in cls._IGNORE_DIRS):
                        continue
                    for name in names:
                        if name.endswith(".log"):
                            files.append(os.path.join(root, name))
            except Exception:
                continue
        files.sort(key=lambda p: os.path.getmtime(p) if os.path.exists(p) else 0, reverse=True)
        return files[:6]

    @staticmethod
    def _probe_live_runtime() -> tuple:
        """
        Comprueba procesos activos de sesión RustDesk (--cm, --connect, --file-transfer)
        y conexiones TCP ESTABLISHED al relay hbbr (puerto 21117).
        Devuelve (is_active: bool, peer_id: Optional[str], note: str).
        """
        rd_pids = set()
        for proc in psutil.process_iter(["pid", "name", "cmdline"]):
            try:
                pname = (proc.info.get("name") or "").lower()
                if "rustdesk" not in pname:
                    continue
                rd_pids.add(proc.info["pid"])
                cmdline = [str(a) for a in (proc.info.get("cmdline") or [])]
                cmd_low = [a.lower() for a in cmdline]
                if "--cm" in cmd_low:
                    return True, None, "process:--cm (incoming remote session)"
                for flag in ("--connect", "--file-transfer", "--port-forward"):
                    if flag in cmd_low:
                        idx = cmd_low.index(flag)
                        peer = cmdline[idx + 1] if idx + 1 < len(cmdline) else None
                        m_id = _RD_PEER_ID_RE.search(peer or "")
                        return True, (m_id.group(1) if m_id else None), f"process:{flag}"
            except (psutil.NoSuchProcess, psutil.AccessDenied, Exception):
                continue

        if rd_pids:
            try:
                for conn in psutil.net_connections(kind="tcp"):
                    if conn.status == psutil.CONN_ESTABLISHED and conn.raddr and conn.raddr.port in (21117, 21119):
                        if not conn.pid or conn.pid in rd_pids:
                            return True, None, f"socket:hbbr:{conn.raddr.port}"
            except Exception:
                pass
        return False, None, ""

    def check(self) -> dict:
        # 1. Lectura incremental de archivos .log
        for path in self._find_recent_log_files():
            try:
                size = os.path.getsize(path)
                prev_offset = self._offsets.get(path)
                with open(path, "r", encoding="utf-8", errors="ignore") as f:
                    if prev_offset is None or size < prev_offset:
                        f.seek(max(0, size - 8192))
                    else:
                        f.seek(prev_offset)
                    new_chunk = f.read()
                    self._offsets[path] = f.tell()

                if not new_chunk:
                    continue

                for raw_line in new_chunk.splitlines():
                    line = raw_line.strip()
                    if not line:
                        continue
                    self._last_log_entry = line[:200]
                    low = line.lower()
                    if any(m in low for m in _RD_END_MARKERS):
                        self._log_active = False
                        if not self._live_active:
                            self._remote_id = "N/A"
                    elif any(m in low for m in _RD_START_MARKERS):
                        self._log_active = True
                        m_id = _RD_PEER_ID_RE.search(line)
                        if m_id:
                            self._remote_id = m_id.group(1)
            except Exception as e:
                logger.debug(f"Error inspeccionando log de RustDesk ({path}): {e}")

        # 2. Detección en tiempo real por procesos (--cm / --connect) y socket relay (21117)
        was_live = self._live_active
        live_now, live_peer, live_note = self._probe_live_runtime()
        self._live_active = live_now
        if live_now:
            if live_peer:
                self._remote_id = live_peer
            if live_note:
                self._last_log_entry = live_note
        elif was_live and not live_now:
            # La sesión en vivo acaba de cerrarse: limpiar también bandera de log
            self._log_active = False
            self._remote_id = "N/A"

        is_active = self._live_active or self._log_active
        return {
            "is_remote_active": is_active,
            "remote_id": self._remote_id if is_active else "N/A",
            "last_log_entry": self._last_log_entry,
        }


# ----------------------------------------------------------------------
# 4. Captura de Pantalla Comprimida
# ----------------------------------------------------------------------
def capture_screen_bytes(quality: int = 65) -> bytes:
    try:
        img = ImageGrab.grab()
        if img.mode != "RGB":
            img = img.convert("RGB")
        buffer = BytesIO()
        img.save(buffer, format="JPEG", quality=quality, optimize=True)
        return buffer.getvalue()
    except Exception as e:
        logger.error(f"Error en captura de pantalla: {e}")
        return b""


def notify_user_capture(reason: str, requested_by: str = ""):
    """
    Muestra un aviso visible al teletrabajador indicando que se tomó una
    captura de pantalla y su motivo. Se ejecuta en un hilo aparte para no
    bloquear el ciclo de telemetría.
    """
    quien = f" por {requested_by}" if requested_by else ""
    text = (
        f"El supervisor{quien} tomó una captura de pantalla de este equipo.\n\n"
        f"Motivo: {reason or 'Captura periódica configurada'}\n"
        f"Hora: {datetime.now().strftime('%H:%M:%S')}\n\n"
        "Aviso emitido conforme a la Ley N° 31572 (Teletrabajo)."
    )
    MB_OK, MB_ICONINFORMATION, MB_SETFOREGROUND, MB_TOPMOST = 0x0, 0x40, 0x10000, 0x40000

    def _show():
        try:
            ctypes.windll.user32.MessageBoxW(
                0, text, "Aviso de supervisión - Captura de pantalla",
                MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND | MB_TOPMOST,
            )
        except Exception as e:
            logger.warning(f"No se pudo mostrar el aviso de captura: {e}")

    threading.Thread(target=_show, daemon=True).start()


def parse_hhmm(value: str, default: dtime) -> dtime:
    try:
        h, m = value.strip().split(":")
        return dtime(int(h), int(m))
    except Exception:
        logger.warning(f"Hora inválida en config.ini: '{value}'. Se usa {default.strftime('%H:%M')}.")
        return default


# ----------------------------------------------------------------------
# 5. Búfer Local SQLite (Resistencia a Desconexiones, modo WAL, 72 h)
# ----------------------------------------------------------------------
class LocalBuffer:
    def __init__(self, db_path: str = os.path.join(BASE_DIR, "offline_buffer.db"), retention_hours: int = 72):
        self.db_path = db_path
        self.retention_hours = retention_hours
        self._init_db()

    def _connect(self):
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def _init_db(self):
        with self._connect() as conn:
            conn.execute("""
            CREATE TABLE IF NOT EXISTS pending_telemetry (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """)

    def push(self, payload: dict):
        try:
            cutoff = (datetime.now(timezone.utc) - timedelta(hours=self.retention_hours)).isoformat()
            with self._connect() as conn:
                conn.execute("DELETE FROM pending_telemetry WHERE created_at < ?", (cutoff,))
                conn.execute(
                    "INSERT INTO pending_telemetry (payload_json, created_at) VALUES (?, ?)",
                    (json.dumps(payload), datetime.now(timezone.utc).isoformat())
                )
        except Exception as e:
            logger.error(f"Error guardando en buffer local: {e}")

    def has_pending(self) -> bool:
        try:
            with self._connect() as conn:
                row = conn.execute("SELECT 1 FROM pending_telemetry LIMIT 1").fetchone()
                return row is not None
        except Exception:
            return False

    def pop_batch(self, limit: int = 50) -> list:
        try:
            with self._connect() as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT id, payload_json FROM pending_telemetry ORDER BY id ASC LIMIT ?", (limit,))
                return cursor.fetchall()
        except Exception as e:
            logger.error(f"Error leyendo buffer local: {e}")
            return []

    def remove(self, ids: list):
        if not ids:
            return
        try:
            with self._connect() as conn:
                conn.executemany("DELETE FROM pending_telemetry WHERE id = ?", [(i,) for i in ids])
        except Exception as e:
            logger.error(f"Error eliminando de buffer local: {e}")


# ----------------------------------------------------------------------
# 6. Agente Principal de Telemetría
# ----------------------------------------------------------------------
class TelemetryAgent:
    def __init__(self, config_path: str = os.path.join(BASE_DIR, "config.ini")):
        self.config = configparser.ConfigParser()
        if not os.path.exists(config_path):
            logger.error(f"Falta config.ini en {os.path.abspath(config_path)}")
            sys.exit(1)
            
        self.config.read(config_path, encoding="utf-8")
        
        self.server_host = self.config.get("SERVER", "host", fallback="127.0.0.1")
        self.server_port = self.config.getint("SERVER", "port", fallback=8000)
        self.protocol = self.config.get("SERVER", "protocol", fallback="http")
        self.api_token = self.config.get("SERVER", "api_token", fallback="")
        # HTTPS con la CA interna de Caddy (modo seguro): ruta al root.crt, relativa a la carpeta del agente
        ca_cert = self.config.get("SERVER", "ca_cert", fallback="").strip()
        if ca_cert and not os.path.isabs(ca_cert):
            ca_cert = os.path.join(BASE_DIR, ca_cert)
        if ca_cert and not os.path.isfile(ca_cert):
            logger.error(f"No se encontró el certificado de la CA indicado en ca_cert: {ca_cert}")
        self.tls_verify = ca_cert if ca_cert else True
        
        self.client_id = self.config.get("CLIENT", "client_id", fallback="CLIENT_01_UNKNOWN")
        self.student_name = self.config.get("CLIENT", "student_name", fallback="Alumno UPT")
        
        self.heartbeat_interval = self.config.getint("TELEMETRY", "heartbeat_interval", fallback=5)
        self.idle_threshold = self.config.getint("TELEMETRY", "idle_threshold_seconds", fallback=60)
        self.enable_sysmon = self.config.getboolean("TELEMETRY", "enable_sysmon", fallback=True)
        # Capturas automáticas desactivadas por defecto (proporcionalidad, Ley N° 31572)
        self.auto_screenshot_interval = self.config.getint("TELEMETRY", "auto_screenshot_interval", fallback=0)
        self.screenshot_quality = self.config.getint("TELEMETRY", "screenshot_quality", fallback=65)

        # Privacidad: horario laboral permitido para capturas y aviso visible
        self.work_start = parse_hhmm(self.config.get("PRIVACY", "work_hours_start", fallback="08:00"), dtime(8, 0))
        self.work_end = parse_hhmm(self.config.get("PRIVACY", "work_hours_end", fallback="18:00"), dtime(18, 0))
        self.notify_on_capture = self.config.getboolean("PRIVACY", "notify_on_capture", fallback=True)
        
        self.base_url = f"{self.protocol}://{self.server_host}:{self.server_port}/api/v1"
        self.headers = {
            "Authorization": f"Bearer {self.api_token}",
            "X-Client-ID": self.client_id
        }
        
        self.buffer = LocalBuffer()
        self.sysmon = SysmonCollector()
        self.rustdesk = RustDeskSessionDetector()
        self.last_screenshot_time = time.time()
        logger.info(f"Agente inicializado para: {self.client_id} ({self.student_name})")
        logger.info(f"Destino Debian: {self.base_url}" + (f" (CA: {self.tls_verify})" if self.tls_verify is not True else ""))
        logger.info(
            f"Capturas permitidas solo entre {self.work_start.strftime('%H:%M')} y "
            f"{self.work_end.strftime('%H:%M')} | Aviso al usuario: {'sí' if self.notify_on_capture else 'no'} | "
            f"Automáticas: {'cada ' + str(self.auto_screenshot_interval) + ' s' if self.auto_screenshot_interval > 0 else 'desactivadas'}"
        )

    def is_within_work_hours(self) -> bool:
        """Desconexión digital: no se capturan pantallas fuera del horario laboral."""
        now = datetime.now().time()
        if self.work_start <= self.work_end:
            return self.work_start <= now < self.work_end
        # Horario que cruza la medianoche (ej. 22:00 - 06:00)
        return now >= self.work_start or now < self.work_end

    def collect_payload(self) -> dict:
        idle_secs = get_idle_seconds()
        is_idle = idle_secs >= self.idle_threshold
        rustdesk_data = self.rustdesk.check()
        fg_win = get_foreground_window_title()
        if rustdesk_data.get("is_remote_active") and rustdesk_data.get("remote_id") in (None, "", "N/A"):
            m_win = re.match(r"^\s*(\d{8,11})\s*-\s*(?:Remote Desktop\s*-\s*)?RustDesk\b", fg_win or "", re.IGNORECASE)
            if m_win:
                rustdesk_data["remote_id"] = m_win.group(1)

        sysmon_events = self.sysmon.collect(max_events=10) if self.enable_sysmon else []

        payload = {
            "client_id": self.client_id,
            "student_name": self.student_name,
            "hostname": socket.gethostname(),
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "idle_seconds": round(idle_secs, 1),
            "is_idle": is_idle,
            "foreground_window": fg_win,
            "cpu_percent": psutil.cpu_percent(interval=None),
            "ram_percent": psutil.virtual_memory().percent,
            "rustdesk_session": rustdesk_data,
            "sysmon_events": sysmon_events
        }
        return payload

    def flush_offline_buffer(self) -> bool:
        """
        Vacía los datos diferidos en estricto orden cronológico ANTES de enviar
        el registro actual, preservando la integridad de las sesiones remotas.
        Devuelve True si el búfer quedó vacío (o ya estaba vacío).
        """
        url = f"{self.base_url}/telemetry"
        total_sent = 0
        while True:
            pending = self.buffer.pop_batch(limit=50)
            if not pending:
                if total_sent:
                    logger.info(f"Buffer offline sincronizado en orden: {total_sent} registros enviados.")
                return True

            success_ids = []
            aborted = False
            for row_id, raw_json in pending:
                try:
                    payload = json.loads(raw_json)
                    resp = requests.post(url, json=payload, headers=self.headers, verify=self.tls_verify, timeout=4)
                    if resp.status_code == 200:
                        success_ids.append(row_id)
                        total_sent += 1
                    else:
                        aborted = True
                        break
                except Exception:
                    aborted = True
                    break

            if success_ids:
                self.buffer.remove(success_ids)
            if aborted:
                if total_sent:
                    logger.info(f"Buffer offline sincronizado parcialmente: {total_sent} registros enviados.")
                return False

    def send_telemetry(self, payload: dict):
        # 1. Si hay registros diferidos en disco, vaciarlos primero en orden cronológico
        if self.buffer.has_pending():
            if not self.flush_offline_buffer():
                logger.warning("Servidor Debian aún no disponible. Registro actual encolado al final del búfer.")
                self.buffer.push(payload)
                return

        # 2. Enviar el registro actual
        url = f"{self.base_url}/telemetry"
        try:
            resp = requests.post(url, json=payload, headers=self.headers, verify=self.tls_verify, timeout=4)
            if resp.status_code == 200:
                data = resp.json()
                logger.info(
                    f"OK | Inactivo: {payload['idle_seconds']}s | CPU: {payload['cpu_percent']}% | "
                    f"RAM: {payload['ram_percent']}% | Remoto: {payload['rustdesk_session']['is_remote_active']}"
                )
                
                # Revisar si el supervisor pidió captura inmediata desde el Dashboard
                if data.get("request_screenshot", False):
                    reason = data.get("screenshot_reason", "")
                    logger.info(f"Orden de captura bajo demanda recibida desde el Dashboard. Motivo: {reason}")
                    self.send_screenshot(
                        trigger="demand",
                        reason=reason,
                        requested_by=data.get("requested_by", ""),
                    )
            else:
                logger.warning(f"Error servidor: HTTP {resp.status_code}. Guardando en buffer local...")
                self.buffer.push(payload)
        except requests.exceptions.RequestException:
            logger.warning("Servidor Debian no responde. Registro guardado en buffer offline.")
            self.buffer.push(payload)

    def send_screenshot(self, trigger: str = "periodic", reason: str = "", requested_by: str = ""):
        if not self.is_within_work_hours():
            logger.info(
                f"Captura ({trigger}) rechazada: fuera del horario laboral "
                f"{self.work_start.strftime('%H:%M')}-{self.work_end.strftime('%H:%M')} (desconexión digital)."
            )
            return

        url = f"{self.base_url}/screenshot"
        img_bytes = capture_screen_bytes(quality=self.screenshot_quality)
        if not img_bytes:
            return

        # Aviso visible al trabajador (después de capturar, para no aparecer en la imagen)
        if self.notify_on_capture:
            notify_user_capture(reason, requested_by)

        files = {"file": ("screenshot.jpg", img_bytes, "image/jpeg")}
        data = {
            "client_id": self.client_id,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "trigger": trigger,
            "window_title": get_foreground_window_title(),
            "reason": reason or ("Captura periódica configurada" if trigger == "periodic" else ""),
            "requested_by": requested_by,
        }
        try:
            resp = requests.post(url, files=files, data=data, headers=self.headers, verify=self.tls_verify, timeout=8)
            if resp.status_code == 200:
                logger.info(f"Captura transmitida con éxito ({len(img_bytes)/1024:.1f} KB, trigger: {trigger}).")
            else:
                logger.warning(f"Fallo captura: HTTP {resp.status_code}")
        except Exception as e:
            logger.warning(f"No se pudo enviar captura de pantalla: {e}")

    def run(self):
        logger.info("Iniciando monitoreo de telemetría y auditoría continua...")
        while True:
            try:
                payload = self.collect_payload()
                self.send_telemetry(payload)
                
                if self.auto_screenshot_interval > 0:
                    now = time.time()
                    if now - self.last_screenshot_time >= self.auto_screenshot_interval:
                        self.send_screenshot(trigger="periodic")
                        self.last_screenshot_time = now
            except KeyboardInterrupt:
                logger.info("Agente detenido por el usuario.")
                break
            except Exception as e:
                logger.error(f"Error en ciclo principal: {e}")
                
            time.sleep(self.heartbeat_interval)


if __name__ == "__main__":
    agent = TelemetryAgent()
    agent.run()
