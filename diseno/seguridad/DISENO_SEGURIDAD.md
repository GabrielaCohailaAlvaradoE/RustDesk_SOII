# Diseño de seguridad y controles implementados

**Fuente:** Informe de Proyecto N.º 02, sección 8 ([PDF](../Informe_U2_Diseno_RustDesk.pdf)). Metodología ISO/IEC 27005:2022, escalas de NIST SP 800-30 Rev. 1, controles del Anexo A de ISO/IEC 27001:2022 y funciones del NIST CSF 2.0.

## 1. Zonas de confianza

```mermaid
flowchart LR
  Z0["Z0 · Internet<br/>solo ve UDP 51820"] --> Z1["Z1 · Túnel WireGuard<br/>clave por equipo"]
  Z1 --> Z2["Z2 · Segmento de origen<br/>nftables por subred"]
  Z2 --> Z3["Z3 · Caddy TLS 1.3 + API<br/>token Bearer de agentes<br/>contraseña Argon2id + rol"]
  Z3 --> Z4["Z4 · Datos<br/>bitácora encadenada SHA-256<br/>capturas con hash"]
```

Un atacante externo solo ve el puerto 51820, que no responde sin una clave válida. Quien obtuviera la clave de una estación entraría al segmento de estaciones. El dashboard exige además contraseña y un rol autorizado; el diseño agrega TOTP, el filtro de rutas por segmento en Caddy y un token por estación (pendientes en el código, ver la tabla).

## 2. Riesgos

| ID | Riesgo | Nivel inherente | Controles | Nivel residual |
| --- | --- | --- | --- | --- |
| R01 | Acceso no autorizado al dashboard | 15 Crítico | C03, C04, C05 | 5 Medio |
| R02 | Ataque a servicios expuestos a internet | 16 Crítico | C01, C02 | 4 Bajo |
| R03 | Pérdida de telemetría por cortes | 9 Medio | C10, C11 | 3 Bajo |
| R04 | Manipulación de registros sin detección | 10 Alto | C07, C08 | 5 Medio |
| R05 | Divulgación de capturas de pantalla | 10 Alto | C04, C06, C12 | 5 Medio |
| R06 | Supervisión desproporcionada o fuera de horario | 12 Alto | C13, C14 | 4 Bajo |
| R07 | Desfase horario que invalida la correlación | 9 Medio | C15 | 3 Bajo |
| R08 | Desactivación del agente o de Sysmon | 9 Medio | C09, C16 | 6 Medio |
| R09 | Vulnerabilidades sin parche | 12 Alto | C17 | 8 Medio |
| R10 | Pérdida de datos del servidor | 8 Medio | C10 | 4 Bajo |
| R11 | Robo de clave WireGuard o token de una estación | 8 Medio | C02, C18 | 4 Bajo |
| R12 | Sobrecarga del equipo del teletrabajador | 6 Medio | C16 | 3 Bajo |

## 3. Controles: diseño frente a implementación

Leyenda: ✅ implementado y activo en VPS / probado · 🟡 implementado parcialmente · ⏳ proyectado a futuro.

| ID | Control | ISO 27001 / CSF | Estado | Dónde está | Verificación |
| --- | --- | --- | --- | --- | --- |
| C01 | Único puerto público (WireGuard); firewall con política de descarte | 8.20, 8.22 · PR.IR | ✅ | Activo en VPS Debian 12: [`nftables.conf`](../../server/infra/nftables.conf), `ip_forward=0` | `nft list ruleset` + `ss -tulnp` en VPS |
| C02 | Clave WireGuard distinta por equipo; revocación quitando el par | 8.5, 5.17 · PR.AA | ✅ | Activo en VPS (`wg0`, 6 pares): [`generar_perfiles_wireguard.py`](../../server/infra/generar_perfiles_wireguard.py) | `wg show` (5 estaciones conectadas) |
| C03 | Contraseñas Argon2id y bloqueo tras 5 intentos | 5.17, 8.5 · PR.AA | ✅ | `hash_password`, `verify_dashboard` en `main.py` | Prueba «fuerza bruta: bloqueo en el 5.º intento» |
| C04 | TOTP obligatorio para administrador y supervisor | 8.5 · PR.AA | ⏳ | Pendiente en `main.py` | CP-11 |
| C05 | RBAC con tres roles y mínimo privilegio | 5.15, 5.18, 8.2 · PR.AA | ✅ | `ROLE_PERMISSIONS`, `require_permission` | Pruebas de RBAC (admin sin acceso a capturas) |
| C06 | TLS 1.3; escape de salida en el dashboard; filtro por segmento | 8.24, 8.28 · PR.DS | ✅ / 🟡 | Escape `esc()` (✅) + **Caddy TLS 1.3 activo en `10.50.10.1:443`** ([`Caddyfile`](../../server/Caddyfile), ✅); filtro L7 F10/F11 (⏳) | Prueba anti-XSS; HTTPS TLS 1.3 en VPS |
| C07 | Bitácora encadenada SHA-256 con verificación | 8.15, 5.28 · DE.CM | ✅ | `audit_log`, `verify_audit_chain`; botón «Integridad SHA-256» | Prueba automatizada + 28 bloques íntegros en VPS |
| C08 | Hash SHA-256 de cada captura | 5.28, 8.15 · PR.DS | ✅ | `receive_screenshot`, `file_intact` en la galería | Prueba «alterar 1 byte se detecta» + 9 capturas reales |
| C09 | Alerta si una estación deja de enviar datos > 60 s | 8.16 · DE.CM | ✅ | `check_offline_clients` + Bot Telegram `@Monitor_Rust_SOll_bot` | Prueba «Sin señal» + alertas reales en Telegram |
| C10 | Respaldo 3-2-1 cifrado y prueba de restauración | 8.13 · RC.RP | 🟡 | Procedimiento documentado en el [manual técnico](../../manuales/tecnico/MANUAL_TECNICO.md#8-respaldo-y-restauración) | CP-18 |
| C11 | Búfer local de 72 h | 8.14 · PR.IR | ✅ | `LocalBuffer` SQLite WAL FIFO del agente | Prueba FIFO + PoC 9/9 recuperados |
| C12 | Retención y borrado automáticos (30, 90, 365 días) | 8.10 · PR.DS | ⏳ | Pendiente: hoy no hay borrado automático | CP-10, CP-18 |
| C13 | Motivo obligatorio y aviso visible antes de cada captura | 5.34 · GV.PO | ✅ | `ScreenshotRequest` (≥ 10 caracteres); `notify_user_capture` | Pruebas de motivo + validación en piloto |
| C14 | Fuera de horario solo metadatos de sesión | 5.34, 5.31 · GV.OC | 🟡 | `is_within_work_hours` del agente bloquea capturas fuera de horario; la ventana activa aún se envía | Pruebas de capturas |
| C15 | Sincronización NTP | 8.17 · PR.PS | ✅ | `systemd-timesyncd` en VPS Debian 12 y `w32time` en Windows 11 + marcas ISO-8601 UTC | CP-04 |
| C16 | Agente con recuperación automática | 8.9 · PR.PS | ✅ | Ejecutable `.exe` + tarea programada `ONLOGON` ([manual de despliegue](../../manuales/tecnico/MANUAL_DESPLIEGUE.md)) | CP-16 |
| C17 | Actualización semanal de Debian e imágenes fijadas | 8.8, 8.32 · ID.RA | ⏳ | Procedimiento PM del informe U2 | Registro de mantenimiento |
| C18 | Token por estación guardado solo como hash y rotado cada 90 días | 5.17 · PR.AA | ⏳ | Hoy existe un único `API_TOKEN` compartido (generado al azar por `deploy_debian.sh`) | — |

## 4. Matriz de permisos por rol

| Función | Supervisor | Admin | Auditor |
| --- | :---: | :---: | :---: |
| Ver el panel, sesiones y timeline | ✅ | ✅ | ✅ |
| Pedir capturas | ✅ | — | — |
| Ver capturas | ✅ | — | ✅ |
| Verificar la bitácora | ✅ | ✅ | ✅ |
| Exportar CSV/JSON | ✅ | ✅ | ✅ |
| Probar Telegram | ✅ | ✅ | — |

## 5. Privacidad (Ley N.° 29733, D. S. 016-2024-JUS y Ley N.° 31572)

- **No se registra:** pulsaciones de teclado, contenido escrito, cámara, micrófono ni historial del navegador.
- **Capturas:** solo bajo demanda, con motivo, aviso al trabajador, en horario 08:00–18:00 y con hash. El borrado a los 30 días está diseñado y pendiente.
- **Fuera de horario:** no se toman capturas. El diseño prevé enviar solo metadatos de sesión; hoy el título de la ventana activa todavía se envía.
- **Telegram:** solo metadatos (estación, tipo de evento, hora y motivo de las capturas); nunca capturas ni títulos de ventana.
- La conformidad legal se declara como objetivo de diseño; no es una certificación.
