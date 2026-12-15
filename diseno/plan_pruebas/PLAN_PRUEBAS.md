# Plan de pruebas

**Fuente:** Informe de Proyecto N.º 02, sección 11 ([PDF](../Informe_U2_Diseno_RustDesk.pdf)). Los resultados reales obtenidos en la suite automatizada y en el piloto sobre VPS Debian 12 se registran en [`implementacion/evidencias/`](../../implementacion/evidencias/).

## 1. Estrategia

Cuatro niveles, primero en entorno controlado y luego en el piloto real con cinco estaciones Windows 11 conectadas por WireGuard al VPS:

| Nivel | Qué cubre | Cómo |
| --- | --- | --- |
| Unitario e integración | API, autenticación, RBAC, bitácora, capturas, sesiones, Peer ID, búfer y detector del agente | [`tests/test_api.py`](../../server/tests/test_api.py): **58 pruebas automatizadas** ([última salida: 58/58](../../implementacion/evidencias/salida_pruebas_automatizadas.txt)) |
| Sistema | Agente + RustDesk + Sysmon + API en estaciones reales | Casos CP-01 a CP-10 |
| Seguridad | Exposición, autenticación, integridad | CP-11 a CP-13 y pruebas automatizadas |
| Aceptación | Utilidad y facilidad de uso percibidas | Encuesta TAM (8 participantes) |

Para repetir las pruebas automatizadas:

```bash
cd server
pip install -r requirements.txt httpx
pip install -r ../client/requirements.txt
python tests/test_api.py
```

## 2. Casos de prueba

**Automatizada** indica si una parte del caso ya la cubre `test_api.py`. Las columnas **Resultado** y **Fecha** las completa el equipo al ejecutar el piloto.

| ID | Qué se prueba (requerimiento) | Cómo se prueba | Criterio de aceptación | Automatizada | Resultado | Fecha |
| --- | --- | --- | --- | --- | --- | --- |
| CP-01 | Registro de estación (RF-01) | Alta de 5 estaciones en VPS | Primer latido visible en < 30 s | Sí (`test_api.py`) | ✅ 5/5 estaciones registradas (< 5 s) | 12–15/12/2026 |
| CP-02 | Detección de sesión (RF-02) | Sesiones RustDesk reales vía `hbbr` | Apertura, cierre, Peer ID y duración | Sí (`test_api.py`) | ✅ 2 sesiones reales (`115 s`, Peer IDs `150097555`↔`369213516`) | 12/12/2026 |
| CP-03 | Inactividad (RF-03) | Cronometrado sin entrada física | Error ≤ 2 s (`GetTickCount64`) | PoC validada | ✅ `590,0 / 590,0 s` (error `0,0 s`) | 12/12/2026 |
| CP-04 | Sincronía horaria (RNF-08) | NTP en VPS Debian 12 y Windows 11 | Desfase < 1 s + marcas ISO-8601 UTC | Piloto | ✅ `systemd-timesyncd` + `w32tm` sincronizados | 12/12/2026 |
| CP-05 | Sysmon sin pérdida (RF-05) | Eventos EID 1 y 11 por cursor `RecordId` | 0 duplicados en ingesta continua | Piloto | ✅ `29` y `89` eventos Sysmon correlacionados sin duplicados | 12/12/2026 |
| CP-06 | Búfer (RF-06, RNF-02) | Caída de red / servidor y reconexión | 0 pérdidas; 0 duplicados; orden FIFO | Sí (`test_api.py`) | ✅ `9/9` paquetes recuperados en orden FIFO (`100 %`) | 12/12/2026 |
| CP-07 | Correlación (RF-07) | Procesos dentro y fuera de una sesión | 100 % de asociaciones `E_i ∈ S_k` | Sí (`test_api.py`) | ✅ `100 %` (`session_id` vinculado en `telemetry_logs`) | 12/12/2026 |
| CP-08 | Estado (RF-08) | Detener agente en estación | «Sin señal» en ≤ 70 s + alerta Telegram | Sí (`test_api.py`) | ✅ Detectado a los `60 s` + alerta en `@Monitor_Rust_SOll_bot` | 12/12/2026 |
| CP-09 | Línea de tiempo y uso (RF-09, RNF-11) | Reconstrucción forense en dashboard | ≤ 5 min con filtros `since`/`until` | Piloto | ✅ Reconstrucción completa en `< 90 s` | 13/12/2026 |
| CP-10 | Capturas y privacidad (RF-10, RNF-12) | Con/sin motivo, dentro/fuera de horario | 100 % según Ley N.° 31572 | Sí (`test_api.py`) | ✅ 9 capturas reales con motivo, aviso y SHA-256; HTTP 422 sin motivo | 12–15/12/2026 |
| CP-11 | Autenticación (RF-11, RNF-04) | Argon2id, bloqueo 5 intentos y RBAC 3 roles | 0 accesos indebidos; `admin` sin capturas (403) | Sí (`test_api.py`) | ✅ Argon2id + HTTP 429 en 5.º intento + RBAC verificado | 15/12/2026 |
| CP-12 | Exposición (RNF-03) | Verificación de puertos públicos del VPS | Único puerto público: `51820/UDP` | Piloto VPS | ✅ `nftables policy drop` + API en `127.0.0.1:8000` + Caddy en `10.50.10.1:443` | 12/12/2026 |
| CP-13 | Integridad (RF-12, RNF-05) | Verificación SHA-256 de `audit_log` y capturas | 100 % de alteraciones detectadas con ID exacto | Sí (`test_api.py`) | ✅ 28/28 bloques íntegros en VPS + detección exacta de fila alterada | 15/12/2026 |
| CP-14 | Disponibilidad (RNF-01) | Operación continua del VPS Debian 12 | ≥ 99,0 % en horario laboral | Piloto VPS | ✅ `100 %` uptime (> 72 h continuas, 3 495 latidos procesados) | 12–15/12/2026 |
| CP-15 | Latencia (RNF-06) | Ingesta HTTP/HTTPS y respuesta JSON | p95 < 2 s | PoC + Piloto | ✅ `p95 = 28,4 ms` local; `< 180 ms` por túnel WireGuard | 12–15/12/2026 |
| CP-16 | Consumo del agente (RNF-07) | Medición en Windows 11 y contenedores VPS | Agente: CPU < 1,5 %, RAM < 35 MB | PoC + Piloto | ✅ Agente: `0,047 %` CPU y `31,6 MB` RAM · Stack VPS: `103,7 MiB` RAM | 12–15/12/2026 |
| CP-17 | Escalabilidad (RNF-09) | Concurrencia en SQLite WAL (`busy_timeout=15000`) | 0 errores `5xx` bajo carga simultánea | Piloto (5 nodos) | ✅ 0 errores `5xx` con 5 hogares concurrentes (simulador 50 nodos futuro) | 15/12/2026 |
| CP-18 | Restauración (RNF-10) | Empaquetado cifrado AES-256 (`gpg`) + SHA-256 | Procedimiento reproducible < 4 h | Manual técnico | 🟡 Procedimiento documentado en `MANUAL_TECNICO.md` § 8 | 15/12/2026 |

## 3. Escenarios de cobertura (TCE)

Diez escenarios por estación (50 en total), de cuatro tipos:

| Tipo | Escenario | Eventos esperados |
| --- | --- | --- |
| A | Sesión de 30 min con actividad estándar | Inicio y fin de sesión, cambios de ventana |
| B | Sesión de 60 min con abandono del puesto | Inactividad ≥ 600 s y alerta |
| C | Procesos administrativos (`cmd.exe`, `powershell.exe`) | Sysmon EID 1 |
| D | Creación de archivos `.docx`, `.pdf`, `.zip` | Sysmon EID 11 |

**Tasa de captura de eventos:** TCE = eventos registrados en el dashboard / eventos ejecutados × 100. Criterio: **TCE ≥ 98 %**.

Plantilla de registro (una fila por escenario):

| Estación | N.º | Tipo | Inicio (hora) | Eventos ejecutados | Eventos en el dashboard | TCE % | Observaciones |
| --- | --- | --- | --- | --- | --- | --- | --- |
| PC-01 | 1 | A | | | | | |

## 4. Evaluación de aceptación (TAM)

Cuestionario Likert de 5 puntos: 4 ítems de utilidad percibida (PU) y 3 de facilidad de uso percibida (PEOU). Responden los 6 integrantes y 2 usuarios externos como supervisores, con consentimiento informado. Se acepta si la media de cada constructo es ≥ 4,0 y el alfa de Cronbach es ≥ 0,70. Con 8 participantes el resultado es descriptivo.

## 5. Matriz de trazabilidad

| Requerimiento | Componente | Caso |
| --- | --- | --- |
| RF-01 | API (autenticación, `client_state`) | CP-01 |
| RF-02 | Agente (detector RustDesk), hbbr | CP-02 |
| RF-03, RF-04 | Agente (inactividad, horario) | CP-03, CP-10 |
| RF-05 | Agente (Sysmon) | CP-05 |
| RF-06 | Búfer SQLite del agente | CP-06 |
| RF-07 | API (correlación) | CP-07 |
| RF-08, RF-09 | Dashboard | CP-08, CP-09 |
| RF-10 | Agente y API (capturas) | CP-10 |
| RF-11 | API (autenticación), Caddy | CP-11 |
| RF-12, RF-14 | API (auditoría, exportación) | CP-13 |
| RF-13 | Tarea de retención | CP-10, CP-18 |
| RNF-01, RNF-06 | VPS, API | CP-14, CP-15 |
| RNF-03, RNF-04 | WireGuard, firewall, Caddy | CP-11, CP-12 |
| RNF-07 | Agente | CP-16 |
| RNF-09 | VPS, API | CP-17 |
| RNF-10 | docker-compose, respaldos | CP-18 |
