# Manual técnico

**Proyecto:** Tracking and Analyzing Remote Desktop Connection Logs using RustDesk
**Curso:** Sistemas Operativos II · Universidad Privada de Tacna · Docente: Ing. Renzo Taco Coayla
**Versión de la API:** 1.3.0 · **Fecha:** diciembre de 2026

Este manual explica cómo está construido el sistema: componentes, código, API, base de datos, configuración, seguridad, pruebas y operación. Para instalarlo paso a paso, consulte el [Manual de Despliegue](MANUAL_DESPLIEGUE.md). Para usar el dashboard, el [Manual de Usuario](../usuario/MANUAL_USUARIO.md).

---

## 1. Visión general

El sistema reconstruye lo que ocurrió en cada conexión remota de RustDesk uniendo tres fuentes en una línea de tiempo central:

1. **RustDesk:** cuándo empezó y terminó la sesión y quién se conectó (ID del par).
2. **Windows:** inactividad física, ventana activa, CPU y RAM.
3. **Sysmon:** procesos creados (EID 1) y archivos creados (EID 11).

```mermaid
flowchart LR
  A["Agente Windows<br/>client/agent.py"] -- "HTTP(S) + token<br/>cada 5 s" --> B["API FastAPI<br/>server/main.py"]
  B --> C[("SQLite WAL<br/>db_data/telemetry_audit.db")]
  B --> D[("Capturas JPEG<br/>screenshots/")]
  B --> E["Dashboard web<br/>(servido por la API)"]
  B -. opcional .-> F["Telegram"]
  G["RustDesk Server OSS<br/>hbbs / hbbr"] --- A
```

Los diagramas completos están en [`diseno/arquitectura/ARQUITECTURA.md`](../../diseno/arquitectura/ARQUITECTURA.md) y [`diseno/diagramas/RED_Y_DESPLIEGUE.md`](../../diseno/diagramas/RED_Y_DESPLIEGUE.md).

## 2. Estructura del código

```text
client/
├── agent.py                  # Agente de telemetría (Windows)
├── config.ini                # Configuración del agente
├── build_exe.bat             # Genera el .exe portable con PyInstaller
└── requirements.txt          # requests, psutil, Pillow, pywin32
server/
├── main.py                   # API + dashboard + tareas en segundo plano
├── tests/test_api.py         # 57 pruebas automatizadas
├── docker-compose.yml        # Perfil de laboratorio
├── docker-compose.secure.yml # Perfil endurecido (WireGuard + Caddy)
├── Caddyfile                 # Proxy inverso con TLS 1.3
├── Dockerfile                # Imagen de la API (python:3.11-slim)
├── deploy_debian.sh          # Despliegue automatizado en Debian 12
├── .env.example              # Plantilla de variables de entorno
└── infra/                    # wg0.conf.example, nftables.conf, setup_vpn_hardening.sh
```

## 3. Agente Windows (`client/agent.py`)

| Clase / función | Responsabilidad |
| --- | --- |
| `get_idle_seconds()` | Inactividad con `GetLastInputInfo` y `GetTickCount64`, comparando en módulo 2^32 para no fallar tras 24,8 días encendido |
| `get_foreground_window_title()` | Título de la ventana activa |
| `SysmonCollector` | Lee `Microsoft-Windows-Sysmon/Operational` (EID 1 y 11) con un cursor por `RecordId`: cada evento se envía una sola vez |
| `RustDeskSessionDetector` | Lee los registros de RustDesk (usuario y servicio) de forma incremental y detecta inicio y fin de sesión y el ID del par |
| `LocalBuffer` | Búfer SQLite en modo WAL (`offline_buffer.db`): guarda hasta 72 h sin red y reenvía en orden FIFO |
| `capture_screen_bytes()` / `notify_user_capture()` | Captura JPEG y aviso visible al trabajador con el motivo |
| `TelemetryAgent.is_within_work_hours()` | Rechaza capturas fuera del horario autorizado |
| `TelemetryAgent.run()` | Ciclo principal: reúne el paquete, lo envía, vacía el búfer y atiende órdenes de captura |

**Ciclo de cada latido (por defecto 5 s):**

1. Reúne inactividad, ventana, CPU/RAM, estado de RustDesk y eventos Sysmon nuevos.
2. Si hay paquetes en el búfer, los envía primero, en orden.
3. Envía el paquete. Si falla, lo guarda en el búfer.
4. Si la respuesta trae `request_screenshot = true` y está en horario, muestra el aviso, captura y sube la imagen.

**Archivos que crea el agente en su carpeta:** `agent_activity.log` (registro legible por el trabajador) y `offline_buffer.db`.

### 3.1. Configuración (`config.ini`)

| Sección | Clave | Por defecto | Descripción |
| --- | --- | --- | --- |
| `SERVER` | `host`, `port`, `protocol` | 192.168.1.100, 8000, http | Destino. En modo seguro: `10.50.10.1`, `443`, `https` |
| `SERVER` | `ca_cert` | vacío | Ruta al `root.crt` de la CA interna de Caddy |
| `SERVER` | `api_token` | — | Debe coincidir con `API_TOKEN` del servidor |
| `CLIENT` | `client_id`, `student_name` | — | Identificador (`[A-Za-z0-9_-]`, máx. 64) y nombre |
| `TELEMETRY` | `heartbeat_interval` | 5 | Segundos entre envíos |
| `TELEMETRY` | `idle_threshold_seconds` | 60 | Umbral de inactividad |
| `TELEMETRY` | `enable_sysmon` | true | Leer Sysmon |
| `TELEMETRY` | `auto_screenshot_interval` | 0 | 0 = capturas solo bajo demanda |
| `TELEMETRY` | `screenshot_quality` | 65 | Calidad JPEG |
| `PRIVACY` | `work_hours_start`, `work_hours_end` | 08:00, 18:00 | Horario en que se permiten capturas |
| `PRIVACY` | `notify_on_capture` | true | Aviso visible en cada captura |

## 4. Servidor (`server/main.py`)

Un único archivo organizado en secciones:

| Sección | Contenido |
| --- | --- |
| 0 | Argon2id (`hash_password`, `verify_password`), usuarios y matriz RBAC (`ROLE_PERMISSIONS`) |
| 1 | Base SQLite en modo WAL, migraciones (`_ensure_column`) y bitácora encadenada (`append_audit`, `verify_audit_chain`) |
| 1b | Utilidades de tiempo (UTC y hora local de Perú) |
| 1c | Notificaciones de Telegram (cola de envío y comandos `/estado`, `/sesiones`) |
| 1d | Sesiones remotas, correlación y estado (`update_client_state`, `check_offline_clients`) |
| 2 | Modelos Pydantic, `verify_token`, `verify_dashboard` (bloqueo por intentos), `require_permission` |
| 3 | Endpoints de ingesta de los agentes |
| 4 | Endpoints del dashboard y forenses |
| 5 | HTML del dashboard (`DASHBOARD_HTML`) |

**Hilos en segundo plano** (se inician en `lifespan`): vigilante de «Sin señal» (cada 15 s) y, si está configurado, emisor y lector de Telegram.

### 4.1. API REST

| Método | Ruta | Autenticación | Permiso | Descripción |
| --- | --- | --- | --- | --- |
| POST | `/api/v1/telemetry` | Bearer token | — | Ingesta de un latido; devuelve órdenes pendientes |
| POST | `/api/v1/screenshot` | Bearer token | — | Subida de una captura (multipart) |
| GET | `/` | Basic | `view_dashboard` | Dashboard HTML |
| GET | `/api/v1/dashboard/me` | Basic | — | Usuario, rol y permisos |
| GET | `/api/v1/dashboard/summary` | Basic | `view_dashboard` | Estado de todas las estaciones |
| GET | `/api/v1/dashboard/timeline/{client_id}` | Basic | `view_dashboard` | Línea de tiempo (`limit`, `since`, `until`) |
| GET | `/api/v1/dashboard/sessions/{client_id}` | Basic | `view_dashboard` | Sesiones remotas con duración e indicadores |
| GET | `/api/v1/dashboard/sessions/{client_id}/{session_id}/events` | Basic | `view_dashboard` | Eventos correlacionados de una sesión |
| POST | `/api/v1/dashboard/request-screenshot/{client_id}` | Basic | `request_screenshot` | Pide una captura; cuerpo `{"reason": "..."}` (≥ 10 caracteres) |
| GET | `/api/v1/dashboard/screenshots/{client_id}` | Basic | `view_screenshots` | Galería con motivo, solicitante y `file_intact` |
| GET | `/api/v1/screenshot/download/{filename}` | Basic | `view_screenshots` | Descarga una captura |
| GET | `/api/v1/dashboard/audit` | Basic | `verify_audit` | Últimas entradas de la bitácora |
| GET | `/api/v1/dashboard/audit/verify` | Basic | `verify_audit` | Verifica la cadena SHA-256 |
| GET | `/api/v1/dashboard/export/{sessions\|audit}` | Basic | `export` | Exportación `format=csv\|json`, filtros `client_id`, `since`, `until` |
| POST | `/api/v1/dashboard/telegram/test` | Basic | `test_telegram` | Envía un mensaje de prueba |

FastAPI publica además la documentación interactiva en `/docs` (Swagger) y `/redoc`.

**Ejemplo de paquete de telemetría:**

```json
{
  "client_id": "CLIENT_05_LOPEZ",
  "student_name": "LOPEZ OJEDA, KEYLA NOELIA",
  "hostname": "PC-05",
  "timestamp_utc": "2026-12-03T14:05:10.412+00:00",
  "idle_seconds": 3.2,
  "is_idle": false,
  "foreground_window": "Informe_U3.docx - Word",
  "cpu_percent": 7.5,
  "ram_percent": 61.2,
  "rustdesk_session": {"is_remote_active": true, "remote_id": "123456789"},
  "sysmon_events": [{"event_id": 1, "time": "2026-12-03T14:05:07Z", "summary": "Process Create | Image: C:\\Windows\\System32\\cmd.exe"}]
}
```

**Códigos de error habituales:** 401 sin credenciales o sin token; 403 token incorrecto o rol sin permiso; 422 datos inválidos (por ejemplo, `client_id` con `../`); 429 cuenta bloqueada tras 5 intentos fallidos.

### 4.2. Base de datos

SQLite en modo WAL en `db_data/telemetry_audit.db`. Las tablas se crean y migran solas al arrancar.

| Tabla | Contenido |
| --- | --- |
| `telemetry_logs` | Un registro por latido, con `session_id` si había sesión remota |
| `remote_sessions` | Inicio, fin, motivo de cierre, inactividad máxima, registros y eventos Sysmon |
| `screenshots` | Archivo, motivo, solicitante, ventana y SHA-256 |
| `pending_commands` | Orden de captura pendiente por estación |
| `client_state` | Último estado de cada estación (sin señal, sesión abierta, alertas) |
| `audit_log` | Bitácora encadenada SHA-256 |

El diagrama entidad-relación está en [`ARQUITECTURA.md` § 5](../../diseno/arquitectura/ARQUITECTURA.md#5-modelo-de-datos-implementado). La retención prevista en el diseño (capturas 30 días, telemetría 90 días, bitácora 365 días) está documentada como política operativa.

## 5. Variables de entorno del servidor (`server/.env`)

| Variable | Por defecto | Uso |
| --- | --- | --- |
| `DASHBOARD_USER` / `DASHBOARD_PASSWORD` | supervisor / aleatoria | Rol supervisor |
| `ADMIN_USER` / `ADMIN_PASSWORD` | admin / vacío | Rol admin (solo si se define la contraseña) |
| `AUDITOR_USER` / `AUDITOR_PASSWORD` | auditor / vacío | Rol auditor (solo si se define la contraseña) |
| `MAX_LOGIN_ATTEMPTS` / `LOCKOUT_SECONDS` | 5 / 300 | Bloqueo por fuerza bruta |
| `API_TOKEN` | generado por `deploy_debian.sh` | Token Bearer de los agentes |
| `OFFLINE_AFTER_SECONDS` | 60 | Umbral de «Sin señal» |
| `IDLE_ALERT_SECONDS` | 600 | Inactividad en sesión que genera alerta |
| `DISPLAY_UTC_OFFSET` | -5 | Zona horaria de los mensajes |
| `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID` | vacío | Alertas opcionales |
| `DATA_DIR` / `SCREENSHOTS_DIR` | ./data, ./screenshots | Rutas (en Docker: volúmenes `db_data/` y `screenshots/`) |

## 6. Seguridad implementada

El análisis de riesgos y los 18 controles, con su estado, están en [`diseno/seguridad/DISENO_SEGURIDAD.md`](../../diseno/seguridad/DISENO_SEGURIDAD.md).

| Mecanismo | Cómo funciona |
| --- | --- |
| Contraseñas | Las del `.env` se convierten a Argon2id al arrancar; nunca se comparan en claro |
| Bloqueo | 5 intentos fallidos por usuario e IP bloquean 300 s; el evento `auth_lockout` va a la bitácora |
| RBAC | Supervisor, admin y auditor con mínimo privilegio: el admin técnico no ve ni pide capturas |
| Agentes | Token Bearer comparado en tiempo constante; `client_id` validado con `[A-Za-z0-9_-]` contra recorrido de rutas |
| Dashboard | Todo texto recibido de las estaciones se escapa en el navegador (`esc()`) contra XSS |
| Capturas | Motivo obligatorio, aviso visible, horario 08:00–18:00, SHA-256 y verificación `file_intact` |
| Bitácora | `entry_hash = SHA-256(JSON[prev_hash, ts, actor, action, target, detail])`; alterar, borrar o reordenar una fila rompe la cadena y `/audit/verify` señala el `id` |
| Red (perfil seguro) | API solo en `127.0.0.1:8000`; Caddy con TLS 1.3 solo en `10.50.10.1`; nftables con política de descarte y `ip_forward = 0` |

**Acciones registradas en la bitácora:** `screenshot_requested`, `screenshot_saved`, `session_started`, `session_ended`, `client_offline` y `auth_lockout`.

**Pendientes del diseño:** TOTP (C04), token por estación (C18), retención automática (C12), filtro de rutas por segmento en Caddy (F10/F11) y envío de solo metadatos fuera de horario (C14).

## 7. Pruebas

```bash
cd server
pip install -r requirements.txt httpx
pip install -r ../client/requirements.txt
python tests/test_api.py
```

Las pruebas usan una base y una carpeta temporales; no tocan los datos reales. Resultado actualizado (15/12/2026): **58/58 superadas** ([salida completa](../../implementacion/evidencias/salida_pruebas_automatizadas.txt)).

| Grupo | Qué verifica |
| --- | --- |
| Acceso y entradas | 401 sin credenciales, escape anti-XSS, rechazo de `../` en `client_id` y en nombres de archivo |
| Capturas | Motivo obligatorio, orden consumida una sola vez, nombres únicos, galería con motivo y solicitante |
| Sesiones y estado | Apertura y cierre de sesiones, inferencia de Peer ID, correlación de eventos, «Sin señal», alertas de inactividad |
| Telegram | Desactivado sin configuración, comandos `/estado` y `/sesiones` |
| Seguridad | RBAC de 3 roles, Argon2id, bloqueo en el 5.º intento, SHA-256 de capturas, cadena de la bitácora, exportación |
| Agente | Búfer FIFO en modo WAL y detector de sesiones de RustDesk |

Los casos de sistema y resultados del piloto en VPS (CP-01 a CP-18) están en el [plan de pruebas](../../diseno/plan_pruebas/PLAN_PRUEBAS.md) y en [resultados del piloto VPS](../../implementacion/evidencias/RESULTADOS_PILOTO_VPS.md).

## 8. Respaldo y restauración

El diseño (control C10) prevé un respaldo 3-2-1 cifrado. Mientras no esté automatizado, se hace a mano desde `server/`:

```bash
# Respaldo: detener la API un momento para que la base quede consistente
sudo docker compose stop api
sudo tar -czf /tmp/rustdesk_$(date -u +%Y%m%d).tar.gz db_data screenshots data .env
sudo docker compose start api
# Cifrar con AES-256 (pide una frase de paso que NO debe guardarse en el servidor)
gpg --symmetric --cipher-algo AES256 /tmp/rustdesk_$(date -u +%Y%m%d).tar.gz
sha256sum /tmp/rustdesk_*.tar.gz.gpg > /tmp/rustdesk_respaldo.sha256
```

```bash
# Restauración en un servidor nuevo (con el repositorio clonado, desde server/)
sha256sum -c rustdesk_respaldo.sha256
gpg -d rustdesk_AAAAMMDD.tar.gz.gpg | sudo tar -xz
sudo docker compose up -d
```

Después de restaurar, verifique la bitácora con el botón «Re-verificar cadena» del dashboard. `data/` contiene la llave privada de RustDesk: el respaldo debe guardarse cifrado y fuera del servidor.

## 9. Operación y mantenimiento

| Tarea | Comando o procedimiento | Frecuencia |
| --- | --- | --- |
| Ver el estado de los contenedores | `sudo docker compose ps` | Diaria |
| Ver los registros de la API | `sudo docker compose logs -f api` | Ante incidentes |
| Verificar la bitácora | Botón «Re-verificar cadena» o `GET /api/v1/dashboard/audit/verify` | Semanal |
| Actualizar Debian e imágenes | `sudo apt update && sudo apt upgrade`; `sudo docker compose pull && sudo docker compose up -d --build` | Semanal |
| Respaldo | Procedimiento de la sección 8 | Diaria durante el piloto |

## 10. Limitaciones conocidas

- Base SQLite en lugar de PostgreSQL 16: suficiente para el piloto, pero con un solo escritor a la vez.
- El agente corre como un único proceso en la sesión del usuario; el diseño prevé un servicio SYSTEM y un asistente de sesión separados.
- Sysmon EID 4 y 16 (cambios de estado y configuración) aún no se recolectan.
- El detector de sesiones depende del formato de los registros de RustDesk; debe verificarse con la versión instalada.
- Los controles pendientes del diseño se listan en la sección 6.
