"""
Pruebas automatizadas de la API y del Dashboard (seguridad y flujo de capturas).

Uso (desde la carpeta server/):
    pip install -r requirements.txt httpx
    python tests/test_api.py

Usa una base de datos y una carpeta de capturas temporales: no toca los datos reales.
"""
import os, sys, tempfile, sqlite3
tmp = tempfile.mkdtemp()
# Simular una BD antigua (sin columnas nuevas) para probar la migración
os.makedirs(os.path.join(tmp, "data"))
c = sqlite3.connect(os.path.join(tmp, "data", "telemetry_audit.db"))
c.execute("CREATE TABLE screenshots (id INTEGER PRIMARY KEY AUTOINCREMENT, client_id TEXT NOT NULL, filename TEXT NOT NULL, timestamp_utc TEXT, trigger_mode TEXT, window_title TEXT)")
c.execute("CREATE TABLE pending_commands (client_id TEXT PRIMARY KEY, request_screenshot INTEGER DEFAULT 0)")
c.commit(); c.close()
os.environ.update(DATA_DIR=os.path.join(tmp, "data"), SCREENSHOTS_DIR=os.path.join(tmp, "shots"),
                  DASHBOARD_USER="sup", DASHBOARD_PASSWORD="clave-segura",
                  OFFLINE_AFTER_SECONDS="60", IDLE_ALERT_SECONDS="600")
for k in ("TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID"):
    os.environ.pop(k, None)   # las pruebas nunca contactan a Telegram
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from fastapi.testclient import TestClient
import main
cl = TestClient(main.app)
AG = {"Authorization": "Bearer SECRET_TOKEN_UPT_2026"}
AUTH = ("sup", "clave-segura")
def payload(cid, win):
    return {"client_id": cid, "student_name": "X", "hostname": "h", "timestamp_utc": "2026-12-09T10:00:00+00:00",
            "idle_seconds": 1, "is_idle": False, "foreground_window": win, "cpu_percent": 1, "ram_percent": 2,
            "rustdesk_session": {"is_remote_active": False}, "sysmon_events": []}
r = []
def check(name, cond): r.append((name, cond)); print(("OK  " if cond else "FAIL"), name)

check("dashboard sin login -> 401", cl.get("/").status_code == 401)
check("dashboard con clave mala -> 401", cl.get("/", auth=("sup","x")).status_code == 401)
h = cl.get("/", auth=AUTH)
check("dashboard con login -> 200 + esc()", h.status_code == 200 and "function esc(" in h.text and "onclick=" not in h.text)
check("summary sin login -> 401", cl.get("/api/v1/dashboard/summary").status_code == 401)
check("download sin login -> 401", cl.get("/api/v1/screenshot/download/a.jpg").status_code == 401)
check("telemetry client_id con ../ -> 422", cl.post("/api/v1/telemetry", json=payload("../evil", "w"), headers=AG).status_code == 422)
xss = '<img src=x onerror=alert(1)>'
check("telemetry válida (título XSS se guarda como texto)", cl.post("/api/v1/telemetry", json=payload("CLIENT_05_LOPEZ", xss), headers=AG).status_code == 200)
s = cl.get("/api/v1/dashboard/summary", auth=AUTH).json()
check("summary devuelve el título crudo (se escapa en el navegador)", s["clients"][0]["foreground_window"] == xss)
files = {"file": ("s.jpg", b"\xff\xd8fake", "image/jpeg")}
bad = cl.post("/api/v1/screenshot", files=files, data={"client_id": "../../../tmp/pwn", "timestamp_utc": "t"}, headers=AG)
check("screenshot client_id con ../ -> 400", bad.status_code == 400)
check("pedir captura sin motivo -> 422", cl.post("/api/v1/dashboard/request-screenshot/CLIENT_05_LOPEZ", json={"reason": "corto"}, auth=AUTH).status_code == 422)
check("pedir captura sin login -> 401", cl.post("/api/v1/dashboard/request-screenshot/CLIENT_05_LOPEZ", json={"reason": "Auditoría de incidente 42"}).status_code == 401)
check("pedir captura con motivo -> 200", cl.post("/api/v1/dashboard/request-screenshot/CLIENT_05_LOPEZ", json={"reason": "Auditoría de incidente 42"}, auth=AUTH).status_code == 200)
t = cl.post("/api/v1/telemetry", json=payload("CLIENT_05_LOPEZ", "w"), headers=AG).json()
check("agente recibe orden + motivo + usuario", t["request_screenshot"] and t["screenshot_reason"] == "Auditoría de incidente 42" and t["requested_by"] == "sup")
check("orden se consume una sola vez", cl.post("/api/v1/telemetry", json=payload("CLIENT_05_LOPEZ", "w"), headers=AG).json()["request_screenshot"] is False)
fn = []
for _ in range(2):
    up = cl.post("/api/v1/screenshot", files={"file": ("s.jpg", b"\xff\xd8fake", "image/jpeg")},
                 data={"client_id": "CLIENT_05_LOPEZ", "timestamp_utc": "t", "reason": "Auditoría de incidente 42", "requested_by": "sup"}, headers=AG)
    fn.append(up.json()["filename"])
check("dos capturas seguidas -> nombres distintos", fn[0] != fn[1])
g = cl.get("/api/v1/dashboard/screenshots/CLIENT_05_LOPEZ", auth=AUTH).json()["screenshots"]
check("galería guarda motivo y solicitante", g[0]["reason"] == "Auditoría de incidente 42" and g[0]["requested_by"] == "sup")
check("descarga con login -> 200", cl.get(f"/api/v1/screenshot/download/{fn[0]}", auth=AUTH).status_code == 200)
check("descarga con nombre raro -> 400", cl.get("/api/v1/screenshot/download/..%5Cmain.py", auth=AUTH).status_code in (400, 404))
check("token agente incorrecto -> 403", cl.post("/api/v1/telemetry", json=payload("A", "w"), headers={"Authorization": "Bearer nope"}).status_code == 403)

# ----------------------------------------------------------------------
# Sesiones remotas, correlación, "Sin señal" y Telegram
# ----------------------------------------------------------------------
from datetime import datetime, timezone, timedelta

print("\n-- Sesiones, estado y Telegram --")
check("sin Telegram configurado no se encola nada",
      not main.telegram_enabled() and (main.notify("x") is None) and main._telegram_queue.qsize() == 0)
check("prueba de Telegram informa que está desactivado",
      cl.post("/api/v1/dashboard/telegram/test", auth=AUTH).json()["enabled"] is False)

sent = []
main.notify = sent.append   # captura los mensajes que se enviarían a Telegram

def tel(cid, remote, idle=1, sysmon=None, win="w", ts=None):
    p = payload(cid, win)
    p.update(idle_seconds=idle, is_idle=idle >= 60, timestamp_utc=(ts or datetime.now(timezone.utc)).isoformat(),
             rustdesk_session={"is_remote_active": remote}, sysmon_events=sysmon or [])
    return cl.post("/api/v1/telemetry", json=p, headers=AG).json()

t0 = datetime.now(timezone.utc)
tel("PC_TEST", False, ts=t0)
check("primera conexión avisa por Telegram", any("PC_TEST" in m and "primera vez" in m for m in sent))
sent.clear()
r1 = tel("PC_TEST", True, ts=t0 + timedelta(seconds=5))
check("inicio de sesión remota crea la sesión y avisa", r1["session_id"] is not None and any("inició una sesión remota" in m for m in sent))
sid = r1["session_id"]
r2 = tel("PC_TEST", True, ts=t0 + timedelta(seconds=10), win="cmd.exe",
         sysmon=[{"event_id": 1, "time": "t", "summary": "Process Create: cmd.exe"}])
check("telemetría durante la sesión queda vinculada a ella", r2["session_id"] == sid)
sent.clear()
tel("PC_TEST", True, idle=700, ts=t0 + timedelta(seconds=15))
tel("PC_TEST", True, idle=705, ts=t0 + timedelta(seconds=20))
check("inactividad prolongada en sesión avisa una sola vez", sum("sin usar teclado" in m for m in sent) == 1)
sent.clear()
r3 = tel("PC_TEST", False, ts=t0 + timedelta(seconds=65))
check("fin de sesión cierra la sesión y avisa con duración",
      r3["session_id"] is None and any("terminó la sesión remota" in m and "1 min 00 s" in m for m in sent))
ss = cl.get("/api/v1/dashboard/sessions/PC_TEST", auth=AUTH).json()["sessions"]
check("listado de sesiones: duración, registros y eventos Sysmon",
      len(ss) == 1 and not ss[0]["in_progress"] and ss[0]["duration_seconds"] == 60
      and ss[0]["samples"] == 4 and ss[0]["sysmon_count"] == 1 and ss[0]["max_idle_seconds"] == 705)
ev = cl.get(f"/api/v1/dashboard/sessions/PC_TEST/{sid}/events", auth=AUTH).json()
check("correlación: solo los eventos dentro de la sesión",
      len(ev["events"]) == 4 and any(s["summary"] == "Process Create: cmd.exe" for e in ev["events"] for s in e["sysmon_events"]))
check("eventos de una sesión de otra estación -> 404",
      cl.get(f"/api/v1/dashboard/sessions/CLIENT_05_LOPEZ/{sid}/events", auth=AUTH).status_code == 404)
check("sesiones sin login -> 401", cl.get("/api/v1/dashboard/sessions/PC_TEST").status_code == 401)

# Estación que deja de reportar con una sesión abierta
tel("PC_OFF", True, ts=t0)
sent.clear()
check("estación activa no se marca sin señal", "PC_OFF" not in main.check_offline_clients(t0 + timedelta(seconds=30)))
flagged = main.check_offline_clients(datetime.now(timezone.utc) + timedelta(seconds=120))
so = cl.get("/api/v1/dashboard/sessions/PC_OFF", auth=AUTH).json()["sessions"][0]
check("sin reportes -> 'Sin señal', aviso y sesión cerrada por pérdida de señal",
      "PC_OFF" in flagged and any("sin señal" in m for m in sent) and so["end_reason"] == "pérdida de señal")
check("el aviso de sin señal no se repite", "PC_OFF" not in main.check_offline_clients(datetime.now(timezone.utc) + timedelta(seconds=300)))
con = sqlite3.connect(main.DB_PATH)
con.execute("UPDATE client_state SET last_seen_server = ? WHERE client_id = 'PC_OFF'",
            ((datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat(),))
con.commit(); con.close()
st = {c["client_id"]: c for c in cl.get("/api/v1/dashboard/summary", auth=AUTH).json()["clients"]}
check("dashboard muestra estado 'offline' y en sesión 'remote'/'online'",
      st["PC_OFF"]["status"] == "offline" and st["PC_TEST"]["status"] == "online")
sent.clear()
tel("PC_OFF", False)
st = {c["client_id"]: c for c in cl.get("/api/v1/dashboard/summary", auth=AUTH).json()["clients"]}
check("al volver a reportar avisa y sale de 'Sin señal'",
      any("volvió a reportar" in m for m in sent) and st["PC_OFF"]["status"] == "online")

sent.clear()
cl.post("/api/v1/dashboard/request-screenshot/PC_TEST", json={"reason": "Revisión <b>urgente</b> del ticket 7"}, auth=AUTH)
check("pedir captura avisa por Telegram con el motivo escapado",
      any("solicitó una captura" in m and "&lt;b&gt;urgente&lt;/b&gt;" in m for m in sent))

est = main.handle_command("/estado")
check("comando /estado lista las estaciones con su estado", "PC_TEST" in est and "PC_OFF" in est and "En línea" in est)
check("comando /sesiones lista las sesiones", "PC_TEST" in main.handle_command("/sesiones@MiBot") and "sin señal" in main.handle_command("/sesiones"))
check("comando /ayuda y comandos desconocidos", "/estado" in main.handle_command("/ayuda") and "no reconocido" in main.handle_command("/borrar"))
check("mensajes que no son comandos se ignoran", main.handle_command("hola") is None)

print(f"\n{sum(c for _, c in r)}/{len(r)} pruebas OK")
