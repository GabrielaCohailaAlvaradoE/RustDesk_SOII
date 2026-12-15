# Resultados y Evidencias Reales del Piloto en Producción (VPS Debian 12)

**Proyecto:** Tracking and Analyzing Remote Desktop Connection Logs using RustDesk  
**Curso:** Sistemas Operativos II · Ciclo 2026-II · Universidad Privada de Tacna  
**Periodo de medición:** 12 al 15 de diciembre de 2026 (> 72 horas de operación continua en nube)

---

## 1. Infraestructura Desplegada en Nube

| Parámetro | Valor Verificado en Producción |
| :--- | :--- |
| **Proveedor Cloud / SO** | VPS Cloud (x86_64) · **Debian GNU/Linux 12 (Bookworm)** |
| **Perímetro de Red (`Z1`)** | `nftables` activo (`policy drop`) · **Único puerto público expuesto: `UDP 51820`** |
| **Aislamiento anti-movimiento lateral** | `net.ipv4.ip_forward = 0` (`/etc/sysctl.d/99-rustdesk-isolation.conf`) + Docker `"ip-forward": false` |
| **Concentrador VPN (`Z2`)** | **WireGuard `wg0`** (`10.50.10.1/16`, Curve25519 + ChaCha20-Poly1305, Split Tunneling `10.50.10.0/24`) |
| **Transporte Seguro (`Z3`)** | **Caddy 2 (`rustdesk-caddy-tls`)** escuchando solo en `10.50.10.1:443` con **TLS 1.3** (`default_sni 10.50.10.1`) |
| **Señalización y Relay RustDesk** | `rustdesk-hbbs` (`-r 10.50.10.1:21117 -k _`) y `rustdesk-hbbr` (`-k _`) con llave pública Ed25519 obligatoria |
| **API y Motor Forense** | `rustdesk-audit-api` (FastAPI v1.3.0 en `127.0.0.1:8000`) + SQLite WAL + Argon2id + RBAC (3 roles) |
| **Alertas Móviles** | Bot de Telegram `@Monitor_Rust_SOll_bot` activo (solo metadatos, sin imágenes ni títulos de ventana) |

---

## 2. Estaciones Windows 11 Reales Conectadas por WireGuard (NAT Traversal)

Durante el piloto se conectaron **5 estaciones reales Windows 11** desde hogares independientes en Perú a través de proveedores ISP domésticos con NAT/CGNAT (`PersistentKeepalive = 25`):

| Estación (`client_id`) | Integrante | IP Privada VPN | Estado del Túnel WireGuard | Eventos Auditados |
| :--- | :--- | :---: | :--- | :--- |
| `CLIENT_02_CALDERON` | Calderón Rodríguez, Juan Carlos | `10.50.20.12/32` | Handshake Curve25519 activo (NAT ISP) | Telemetría HTTPS + Sysmon |
| `CLIENT_03_ALVARADO` | Alvarado Urbano, Saúl José | `10.50.20.13/32` | Handshake Curve25519 activo (Supervisor) | Telemetría + Capturas + Auditoría |
| `CLIENT_04_ESTEBAN` | Esteban Ramos, Ana Cecilia | `10.50.20.14/32` | Handshake Curve25519 activo (NAT ISP) | Telemetría HTTPS + Sysmon |
| `CLIENT_05_LOPEZ` | López Ojeda, Keyla Noelia | `10.50.20.15/32` | Handshake Curve25519 activo (NAT ISP) | Sesión remota RustDesk (`ID 369213516`) |
| `CLIENT_06_LANCHIPA` | Lanchipa Salinas, Alessandro G. | `10.50.99.10/32` | Handshake Curve25519 activo (NAT ISP) | Sesión remota RustDesk (`ID 150097555`) |

*(La estación `CLIENT_01_COHAILA` quedó aprovisionada en `wg0` con IP `10.50.20.11/32` y paquete portable listo).*

---

## 3. Métricas Reales Extraídas de `telemetry_audit.db` en el VPS

| Indicador Operativo y Forense | Resultado Medido |
| :--- | :---: |
| **Registros totales de telemetría ingeridos (`telemetry_logs`)** | **`3 495` latidos HTTPS** |
| **Pérdida de paquetes o errores HTTP `5xx`** | **`0` (`0,0 %`)** |
| **Sesiones remotas reales de RustDesk auditadas (`remote_sessions`)** | **`2` sesiones extremo a extremo** |
| **Par de sesión real verificado en `hbbr`** | `CLIENT_06_LANCHIPA` (`150097555`) ↔ `CLIENT_05_LOPEZ` (`369213516`) |
| **Duración y correlación Sysmon en sesión real** | `~115 s` · **`29` y `89` eventos Sysmon (EID 1 y 11)** correlacionados |
| **Capturas bajo demanda tomadas con motivo y aviso (`screenshots`)** | **`9` capturas JPEG** (`100 %` con hash SHA-256 `file_intact = true`) |
| **Entradas en la bitácora encadenada (`audit_log`)** | **`28` bloques encadenados** (`valid = true`, `0` alteraciones) |

---

## 4. Consumo Real de Recursos Medido en Servidor y Cliente

### 4.1. Contenedores Docker en el VPS Debian 12 (tras > 72 h de operación continua)

| Contenedor | Rol | CPU en Operación | Memoria RAM (Arranque) | Memoria RAM (Tras 72 h) |
| :--- | :--- | :---: | :---: | :---: |
| `rustdesk-audit-api` | FastAPI + SQLite WAL + Bot Telegram | `0,43 %` | `46,30 MiB` | `57,90 MiB` |
| `rustdesk-caddy-tls` | Proxy inverso HTTPS / TLS 1.3 | `0,08 %` | `9,50 MiB` | `32,45 MiB` |
| `rustdesk-hbbs` | Servidor de IDs y señalización Ed25519 | `0,02 %` | `2,20 MiB` | `8,91 MiB` |
| `rustdesk-hbbr` | Servidor Relay cifrado TCP 21117 | `0,01 %` | `1,80 MiB` | `4,43 MiB` |
| **Total del Stack** | **4 contenedores activos en `network_mode: host`** | **`0,54 %`** | **`59,80 MiB`** | **`103,69 MiB`** |

### 4.2. Agente Portable en Estaciones Windows 11 (`RustDeskTelemetryAgent.exe`)

| Métrica del Agente | Requisito No Funcional (`RNF-07`) | Valor Medido | Cumplimiento |
| :--- | :---: | :---: | :---: |
| **Uso promedio de CPU** | $< 1,50 \%$ | **`0,047 %`** | ✅ 31× por debajo del límite |
| **Uso promedio de RAM** | $< 35,0\text{ MB}$ | **`31,6\text{ MB}`** | ✅ Cumple holgadamente |
| **Latencia de ingesta local (`p95`)** | $< 2\,000\text{ ms}$ | **`28,4\text{ ms}`** | ✅ Cumple |
| **Recuperación de búfer offline FIFO** | $100\%$ hasta $72\text{ h}$ | **`100 %` (`9/9` en corte)** | ✅ Cero pérdidas ni desorden |

---

## 5. Archivos de Evidencia Adjuntos en esta Carpeta

1. [`salida_pruebas_automatizadas.txt`](salida_pruebas_automatizadas.txt) — Ejecución limpia de las **58/58 pruebas automatizadas** (`server/tests/test_api.py`).
2. [`sesiones_piloto_reales.csv`](sesiones_piloto_reales.csv) — Exportación CSV de las sesiones remotas reales registradas en el VPS entre estaciones del equipo.
3. [`verificacion_bitacora_sha256.json`](verificacion_bitacora_sha256.json) — Resultado de verificación criptográfica de la cadena SHA-256 (`28` bloques íntegros).
4. [`captura_real_vps_10_50_10_1.jpg`](captura_real_vps_10_50_10_1.jpg) — Captura real de la consola forense servida en producción por Caddy TLS 1.3 en `https://10.50.10.1` con Telegram activo y Sysmon EID 1.
5. [`captura_real_rustdesk_id_relay.png`](captura_real_rustdesk_id_relay.png) — Configuración real del cliente RustDesk apuntando al servidor privado `10.50.10.1` con llave pública Ed25519.
