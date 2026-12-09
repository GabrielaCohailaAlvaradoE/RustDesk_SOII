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
                  DASHBOARD_USER="sup", DASHBOARD_PASSWORD="clave-segura")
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
print(f"\n{sum(c for _, c in r)}/{len(r)} pruebas OK")
