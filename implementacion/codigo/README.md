# Código Fuente de la Implementación

Esta carpeta reúne los dos módulos principales del sistema conforme a la estructura exigida en la rúbrica del curso:

- [`agent.py`](agent.py) — **Agente de Telemetría y Auditoría para Windows 10/11** (`652` líneas): medición de inactividad sin keylogging (`GetLastInputInfo` + `GetTickCount64`), lectura incremental de Sysmon (`EID 1` y `EID 11`) mediante cursor `RecordId`, detector híbrido de sesiones RustDesk (`RustDeskSessionDetector`), búfer offline SQLite WAL de 72 h con vaciado FIFO y capturas JPEG bajo demanda con aviso visible conforme a la Ley N.° 31572.
- [`main.py`](main.py) — **API Backend FastAPI + Motor de Correlación + Dashboard SOC** (`2 178` líneas): ingesta autenticada por Bearer Token, correlación automática de eventos con sesiones remotas ($E_i \in S_k$), autenticación Argon2id (RFC 9106), bloqueo anti-fuerza bruta (HTTP 429), control de acceso RBAC de 3 roles (`supervisor`, `admin`, `auditor`), bitácora forense encadenada con SHA-256 (`audit_log`), verificación de integridad de capturas en disco (`file_intact`), exportación CSV/JSON y bot de alertas/comandos en Telegram.

> **Ejecución directa y pruebas automatizadas:** Los paquetes listos para construir los contenedores Docker, compilar el `.exe` con PyInstaller y correr las **58 pruebas automatizadas** se mantienen sincronizados en la raíz del repositorio en [`../../client/`](../../client/) y [`../../server/`](../../server/):
> ```bash
> python server/tests/test_api.py
> ```
