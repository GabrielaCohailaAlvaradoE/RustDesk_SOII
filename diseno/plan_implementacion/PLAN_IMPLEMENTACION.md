# Plan de Implementación y Ejecución en Producción (Unidad III)

**Proyecto:** Tracking and Analyzing Remote Desktop Connection Logs using RustDesk  
**Fuente de diseño:** Informe de Proyecto N.º 02, sección 10 ([`../Informe_U2_Diseno_RustDesk.pdf`](../Informe_U2_Diseno_RustDesk.pdf))  
**Evidencias reales del despliegue:** [`../../implementacion/evidencias/RESULTADOS_PILOTO_VPS.md`](../../implementacion/evidencias/RESULTADOS_PILOTO_VPS.md)

---

## 1. Cronograma y estado de las 15 actividades (A01–A15)

| ID | Fase | Actividad | Entregable / Artefacto verificable | Estado Final U3 |
| :---: | :--- | :--- | :--- | :---: |
| **A01** | Infraestructura | Aprovisionamiento del VPS Linux Debian 12 (x86_64, IPv4 pública dedicada) | VPS operativo en nube con Debian 12 Bookworm | ✅ Completado |
| **A02** | Red y VPN | Generación de llaves Curve25519 y levantamiento del concentrador WireGuard `wg0` (`10.50.10.1/16`, `UDP 51820`) | [`generar_perfiles_wireguard.py`](../../implementacion/scripts/generar_perfiles_wireguard.py), `wg0` activo con 6 pares | ✅ Completado |
| **A03** | Seguridad L3 | Endurecimiento perimetral con `nftables` (`policy drop`, único puerto público `UDP 51820`) y `net.ipv4.ip_forward = 0` | [`nftables.conf`](../../implementacion/configuraciones/nftables.conf), [`setup_vpn_hardening.sh`](../../implementacion/scripts/setup_vpn_hardening.sh) | ✅ Completado |
| **H1** | **Hito de Red** | **Verificación de acceso administrativo exclusivo por túnel VPN antes de cierre perimetral** | Túnel verificado con 5 estaciones Windows 11 desde redes ISP domésticas con NAT | ✅ **Hito superado** |
| **A04** | Escritorio Remoto | Despliegue de `rustdesk-hbbs` y `rustdesk-hbbr` con `-k _` (llave Ed25519 obligatoria) sobre `10.50.10.1` | [`docker-compose.secure.yml`](../../implementacion/configuraciones/docker-compose.secure.yml) | ✅ Completado |
| **A05** | Transporte TLS | Configuración de proxy inverso Caddy con `tls internal` (`TLS 1.3`, `default_sni 10.50.10.1`) y cabeceras HSTS/anti-XSS | [`Caddyfile`](../../implementacion/configuraciones/Caddyfile) | ✅ Completado |
| **A06** | Persistencia | Base de datos SQLite en modo WAL (`busy_timeout=15000`) con tablas desacopladas e índices forenses | `server/main.py` (`init_db`) — 3 495 latidos reales almacenados sin bloqueos | ✅ Completado |
| **A07** | Seguridad App | Hashing Argon2id (RFC 9106), bloqueo anti-fuerza bruta (5 intentos → HTTP 429) y RBAC de 3 roles (`supervisor`, `admin`, `auditor`) | `server/main.py` (`ROLE_PERMISSIONS`, `verify_dashboard`) | ✅ Completado |
| **A08** | Integridad Forense | Bitácora encadenada SHA-256 (`audit_log`), hash SHA-256 por captura JPEG y verificación `file_intact` en disco | `compute_audit_hash`, `/api/v1/dashboard/audit/verify` (28 bloques íntegros en VPS) | ✅ Completado |
| **A09** | Correlación y Alertas | Motor de correlación temporal $E_i \in S_k$, vigilancia de «Sin señal» (> 60 s) e integración con Bot de Telegram | `@Monitor_Rust_SOll_bot` activo (`/estado`, `/sesiones`, alertas en tiempo real) | ✅ Completado |
| **A10** | Agente Windows | Recolección Win32 (`GetLastInputInfo` + `GetTickCount64`), Sysmon EID 1/11 por `RecordId` y búfer offline SQLite WAL FIFO 72 h | [`client/agent.py`](../../client/agent.py) | ✅ Completado |
| **A11** | Detector RustDesk | Detección híbrida incremental de logs (usuario + `LocalSystem`) e inspección en vivo de procesos `--cm`/`--connect`, socket `:21117` y Peer ID | `RustDeskSessionDetector` + inferencia de `remote_id` | ✅ Completado |
| **A12** | Empaquetado | Compilación de ejecutable portable `RustDeskTelemetryAgent.exe` (sin requerir Python en los clientes) y kits por integrante | [`client/build_exe.bat`](../../client/build_exe.bat) | ✅ Completado |
| **A13** | Pruebas Automatizadas | Suite integral unitaria, integración y seguridad (`58/58` aserciones superadas) | [`server/tests/test_api.py`](../../server/tests/test_api.py), [`salida_pruebas_automatizadas.txt`](../../implementacion/evidencias/salida_pruebas_automatizadas.txt) | ✅ Completado |
| **A14** | Piloto Real | Conexión simultánea de estaciones Windows 11 desde distintos hogares, sesiones remotas RustDesk reales y capturas con motivo | 5 estaciones conectadas, 2 sesiones remotas auditadas con Sysmon, 9 capturas SHA-256 | ✅ Completado |
| **A15** | Documentación y Web | Manuales técnico, despliegue y usuario; repositorio según rúbrica; sitio web GitHub Pages con Bootstrap 5.3 | [`index.html`](../../index.html), [`manuales/`](../../manuales/), [`presentacion/`](../../presentacion/) | ✅ Completado |

---

## 2. Gestión del cambio respecto al diseño de Unidad II

Durante el despliegue real en producción (Unidad III) se documentaron con transparencia tres ajustes técnicos de ingeniería:

1. **Motor de almacenamiento (SQLite WAL vs. PostgreSQL 16):** Para mantener la huella total de memoria del servidor en **`103.7 MiB` de RAM** (los 4 contenedores sumados tras 3 días de operación continua), se empleó SQLite con `PRAGMA journal_mode=WAL` y `busy_timeout=15000`, soportando 3 495 inserciones reales con latencia sub-30 ms y cero bloqueos. La migración a PostgreSQL 16 queda proyectada para despliegues superiores a 50 estaciones concurrentes.
2. **Negociación TLS sin nombre de dominio (`default_sni`):** Al conectarse los agentes y el navegador directamente a la IP privada `https://10.50.10.1`, el cliente TLS omite la extensión SNI (RFC 6066). Se incorporó `default_sni 10.50.10.1` en `Caddyfile` para garantizar apretones de manos **TLS 1.3** limpios con la CA interna de Caddy.
3. **Detección de sesiones entrantes en RustDesk 1.5+ (`LocalSystem`):** En instalaciones de servicio de Windows 11, RustDesk escribe bitácoras bajo `System32\config\systemprofile` y levanta un subproceso `--cm` con socket TCP `ESTABLISHED` hacia `hbbr` (`21117`). Se amplió `RustDeskSessionDetector` para combinar ambos mecanismos e inferir el `Peer ID` de la contraparte.
