# Requerimientos y estado de implementación

**Fuente:** Informe de Proyecto N.º 02, sección 4 ([PDF](../Informe_U2_Diseno_RustDesk.pdf)). Prioridad MoSCoW. La columna **Estado** indica el cumplimiento alcanzado tras el despliegue real en el VPS Debian 12 ([`server/`](../../server/), [`client/`](../../client/) y [`evidencias del piloto`](../../implementacion/evidencias/RESULTADOS_PILOTO_VPS.md)).

Leyenda: ✅ implementado y con prueba automatizada · 🟡 implementado parcialmente · ⏳ pendiente del piloto o de infraestructura.

## 1. Requerimientos funcionales

| ID | Requerimiento | Prioridad | Estado | Dónde / cómo se verifica |
| --- | --- | --- | --- | --- |
| RF-01 | Registrar cada estación (código, usuario, ID RustDesk, IP VPN) y emitirle un token | Debe | 🟡 | Registro automático al primer latido (`client_state`) y aviso de estación nueva; el token es común a todas las estaciones |
| RF-02 | Detectar inicio y fin de cada sesión RustDesk con ID del par y duración | Debe | ✅ | `RustDeskSessionDetector` del agente + tabla `remote_sessions`; pruebas «sesión remota» |
| RF-03 | Medir la inactividad física y clasificar el intervalo como activo o inactivo | Debe | ✅ | `GetLastInputInfo` + `GetTickCount64` (sin desborde); umbral configurable en `config.ini` |
| RF-04 | Registrar la ventana activa solo en horario autorizado | Debe | 🟡 | El horario 08:00–18:00 se aplica a las capturas; la ventana activa se envía también fuera de horario |
| RF-05 | Recolectar Sysmon EID 1 y 11 (y 4/16) sin pérdidas ni duplicados | Debe | 🟡 | EID 1 y 11 por `RecordId` sin duplicados; EID 4 y 16 pendientes |
| RF-06 | Conservar hasta 72 h de datos sin conexión y reenviarlos en orden | Debe | ✅ | `LocalBuffer` SQLite WAL FIFO; prueba «LocalBuffer conserva orden FIFO» |
| RF-07 | Asociar cada evento a la sesión remota activa | Debe | ✅ | `session_id` en `telemetry_logs`; prueba «Ver eventos de la sesión» |
| RF-08 | Mostrar el estado de las estaciones: en línea, sin señal (> 60 s), en sesión | Debe | ✅ | Panel principal; prueba «Sin señal» |
| RF-09 | Reconstruir la línea de tiempo con filtros por fecha, tipo y sesión | Debe | ✅ | Timeline forense con `since`/`until`; prueba de filtros |
| RF-10 | Capturas bajo demanda con motivo, aviso visible y SHA-256 | Debe | ✅ | Motivo ≥ 10 caracteres, aviso en pantalla, horario 08:00–18:00 y hash; pruebas de capturas y de integridad en disco |
| RF-11 | Autenticar con contraseña y TOTP y autorizar por rol | Debe | 🟡 | Argon2id + bloqueo tras 5 intentos + RBAC de 3 roles (4 pruebas de RBAC); **TOTP pendiente** |
| RF-12 | Registrar accesos y solicitudes en una bitácora encadenada SHA-256 | Debe | ✅ | `audit_log` + verificación desde el dashboard; prueba de alteración |
| RF-13 | Retención automática: capturas 30 d, telemetría 90 d, bitácora 365 d | Debe | ⏳ | Pendiente: hoy los datos se conservan sin borrado automático |
| RF-14 | Exportar la línea de tiempo de una sesión en CSV con su hash | Debería | 🟡 | Exportación CSV/JSON de sesiones y bitácora con filtros por fecha; falta la timeline de una sesión con el hash del archivo |

## 2. Requerimientos no funcionales

| ID | Atributo | Requerimiento y métrica | Prueba | Estado |
| --- | --- | --- | --- | --- |
| RNF-01 | Disponibilidad | ≥ 99,0 % en horario 08:00–18:00 | CP-14 | ✅ VPS operativo > 72 h continuas con 3 495 latidos sin caída |
| RNF-02 | Disponibilidad | 0 % de pérdida ante cortes de hasta 72 h | CP-06 | ✅ PoC: 9/9 paquetes recuperados tras caída + prueba FIFO WAL |
| RNF-03 | Seguridad | Único puerto público: UDP 51820 | CP-12 | ✅ `nftables` activo en VPS (`policy drop`, `ip_forward=0`, solo `51820/udp`) |
| RNF-04 | Seguridad | WireGuard + TLS 1.3; Argon2id; TOTP para admin y supervisor | CP-11 | ✅ WireGuard + Caddy TLS 1.3 + Argon2id + RBAC activos en VPS (TOTP futuro) |
| RNF-05 | Seguridad | 100 % de las alteraciones de la bitácora detectadas | CP-13 | ✅ Prueba automatizada + 28 bloques SHA-256 verificados en VPS |
| RNF-06 | Rendimiento | Latencia p95 < 2 s | CP-15 | ✅ p95 local = 28,4 ms; ingesta HTTPS por VPN < 180 ms desde Perú |
| RNF-07 | Rendimiento | Agente: CPU < 1,5 % y memoria < 35 MB | CP-16 | ✅ Medido: `0,047 %` CPU y `31,6 MB` RAM (VPS total: `103,7 MiB` RAM) |
| RNF-08 | Rendimiento | Desfase de reloj < 1 s | CP-04 | ⏳ Piloto (`chronyc`, `w32tm`) |
| RNF-09 | Escalabilidad | 50 estaciones sin cambiar código | CP-17 | ⏳ Simulador pendiente |
| RNF-10 | Mantenibilidad | Despliegue reproducible con `docker-compose`; restauración < 4 h | CP-18 | 🟡 Compose listo; falta probar la restauración |
| RNF-11 | Usabilidad | Supervisor nuevo reconstruye una sesión en < 5 min; PEOU ≥ 4,0 | CP-09 | ⏳ Encuesta TAM |
| RNF-12 | Privacidad | Sin teclado ni cámara; fuera de horario solo metadatos | CP-10 | 🟡 Sin teclado ni cámara y sin capturas fuera de horario; la ventana activa aún se envía fuera de horario |

## 3. Actores

| Actor | Rol en el sistema | Permisos |
| --- | --- | --- |
| Supervisor | `supervisor` | Dashboard, sesiones, timeline, pedir y ver capturas, bitácora, exportar |
| Administrador técnico | `admin` | Dashboard, bitácora, exportar y Telegram. **No** ve ni pide capturas |
| Auditor | `auditor` | Solo lectura: dashboard, capturas, verificación de bitácora y exportación |
| Teletrabajador supervisado | Estación con agente | Ve el aviso de cada captura; puede revisar el registro local `agent_activity.log` |
