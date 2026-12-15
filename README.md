# Tracking and Analyzing Remote Desktop Connection Logs using RustDesk

[![GitHub Pages](https://img.shields.io/badge/GitHub%20Pages-Sitio%20Web%20del%20Proyecto-0d6efd?style=for-the-badge&logo=github)](https://gabrielacohailaalvaradoe.github.io/RustDesk_SOII/)
[![Tests](https://img.shields.io/badge/Pruebas%20Automatizadas-58%2F58%20OK-198754?style=for-the-badge&logo=pytest)](implementacion/evidencias/salida_pruebas_automatizadas.txt)
[![Debian 12](https://img.shields.io/badge/Servidor%20VPS-Debian%2012%20+%20WireGuard-A81D33?style=for-the-badge&logo=debian)](diseno/diagramas/RED_Y_DESPLIEGUE.md)
[![TLS 1.3](https://img.shields.io/badge/Seguridad-TLS%201.3%20%7C%20Argon2id%20%7C%20SHA--256-6f42c1?style=for-the-badge&logo=letsencrypt)](diseno/seguridad/DISENO_SEGURIDAD.md)

**Universidad Privada de Tacna (UPT)** · Facultad de Ingeniería · Escuela Profesional de Ingeniería de Sistemas  
**Curso:** Sistemas Operativos II · **Ciclo Académico:** 2026-II · **Docente:** Ing. Renzo Alberto Taco Coayla  
**Portal Web Oficial (GitHub Pages — HTML5 / CSS3 / Bootstrap 5.3):** https://gabrielacohailaalvaradoe.github.io/RustDesk_SOII/

---

## Integrantes del Equipo

| Estación / Segmento VPN | Código | Estudiante | Rol en el Piloto |
| :--- | :---: | :--- | :--- |
| `CLIENT_01_COHAILA` (`10.50.20.11/32`) | `2022075746` | Cohaila Alvarado, Gabriela Estefania | Estación supervisada (Z2 Estaciones) |
| `CLIENT_02_CALDERON` (`10.50.20.12/32`) | `2025001420` | Calderon Rodriguez, Juan Carlos | Estación supervisada (Z2 Estaciones) |
| `CLIENT_03_ALVARADO` (`10.50.20.13/32`) | `2023078332` | Alvarado Urbano, Saul Jose | Supervisor y Administrador VPS |
| `CLIENT_04_ESTEBAN` (`10.50.20.14/32`) | `2023078688` | Esteban Ramos, Ana Cecilia | Estación supervisada (Z2 Estaciones) |
| `CLIENT_05_LOPEZ` (`10.50.20.15/32`) | `2023078690` | Lopez Ojeda, Keyla Noelia | Estación supervisada (Z2 Estaciones) |
| `CLIENT_06_LANCHIPA` (`10.50.99.10/32`) | `2023077278` | Lanchipa Salinas, Alessandro Giuseppe | Nodo de Gestión / Estación (Z2 Admin) |

---

## Resumen Ejecutivo

Plataforma **autohospedada de auditoría forense y trazabilidad de sesiones de escritorio remoto con RustDesk Server OSS**, desplegada en un **VPS Linux Debian 12** y validada con estaciones reales **Windows 11** distribuidas en distintos hogares tras redes domésticas con NAT/CGNAT.

Frente a la opacidad y los altos costos de soluciones comerciales cerradas (AnyDesk, TeamViewer) —cuyos registros locales carecen de contexto de procesos/archivos y son alterables por el usuario—, el sistema integra cinco pilares:

1. **Perímetro Cero Confianza con WireGuard y `nftables`:** Único puerto público expuesto a Internet (`UDP 51820`), segmentación lógica L3 (`10.50.10.0/24` servicios, `10.50.20.0/24` estaciones, `10.50.99.0/24` administración) y bloqueo de movimiento lateral entre estaciones (`net.ipv4.ip_forward = 0`).
2. **Escritorio Remoto Autohospedado (`hbbs` / `hbbr`):** Autenticación obligatoria por llave asimétrica **Ed25519** (`-k _`), operando exclusivamente dentro del túnel VPN (`10.50.10.1`).
3. **Agente Ligero Windows (`RustDeskTelemetryAgent.exe`):** Mide inactividad física real mediante `GetLastInputInfo` + `GetTickCount64` (sin *keylogging*), recolecta eventos de **Sysmon** (`EID 1` creación de procesos y `EID 11` creación de archivos) sin duplicados mediante cursor `RecordId`, detecta sesiones entrantes/salientes de RustDesk con su **Peer ID** y conserva hasta **72 horas** de datos ante cortes de red en un búfer local SQLite WAL FIFO.
4. **Motor de Correlación Forense, RBAC y Criptografía:** Backend **FastAPI** tras proxy **Caddy TLS 1.3** (`https://10.50.10.1`), vinculación automática $E_i \in S_k \iff t_{\text{inicio}} \le t_e \le t_{\text{fin}}$, contraseñas con **Argon2id** (RFC 9106), bloqueo anti-fuerza bruta (HTTP 429), 3 roles con mínimo privilegio (`supervisor`, `admin` sin acceso a capturas, `auditor` solo lectura), **bitácora encadenada SHA-256** (`audit_log`) y verificación de integridad en disco de cada captura JPEG.
5. **Privacidad por Diseño (Ley N.° 31572 y Ley N.° 29733):** Cero captura de pulsaciones, cámara o micrófono; capturas de pantalla desactivadas de forma automática y permitidas **únicamente bajo demanda**, dentro del horario laboral (`08:00–18:00`), con motivo justificado ($\ge 10$ caracteres) y aviso emergente inmediato al trabajador.

---

## Arquitectura Desplegada

```mermaid
flowchart LR
  subgraph W["Estaciones Windows 11 (Hogares con NAT)"]
    AG["Agente .EXE + Búfer WAL 72h<br/>GetLastInputInfo · Ventana activa"]
    SY["Sysmon<br/>EID 1 · EID 11"]
    RD["RustDesk Cliente"]
    WG_C["WireGuard Split-Tunnel"]
    SY --> AG
    RD -. "sesión + Peer ID" .-> AG
    AG --> WG_C
    RD --> WG_C
  end

  subgraph VPS["VPS Cloud · Linux Debian 12"]
    NFT["nftables (policy drop)<br/>Único puerto público: UDP 51820<br/>ip_forward = 0"]
    WG_S["WireGuard wg0<br/>10.50.10.1/16"]
    CAD["Caddy Proxy<br/>TLS 1.3 · 10.50.10.1:443"]
    API["FastAPI + RBAC + Argon2id<br/>127.0.0.1:8000"]
    HB["RustDesk OSS<br/>hbbs / hbbr (-k _)"]
    DB[("SQLite WAL + Capturas<br/>Cadena SHA-256")]
    NFT --> WG_S
    WG_S --> CAD --> API --> DB
    WG_S --> HB
  end

  WG_C == "UDP 51820<br/>ChaCha20-Poly1305" ==> NFT
  API -. "solo metadatos" .-> TG["Bot Telegram<br/>@Monitor_Rust_SOll_bot"]
```

---

## Estructura del Repositorio (Alineada con la Rúbrica Final)

```text
RustDesk_SOII/
├── investigacion/                              # 1. Investigación bibliográfica (PRISMA, 40 artículos)
│   ├── informe.pdf                             # Informe Científico N.º 01 en PDF
│   ├── INFORME_CIENTIFICO_01_RUSTDESK.md       # Informe Científico N.º 01 en Markdown (APA 7)
│   ├── SECCION_3_METODOLOGIA.md                # Metodología PRISMA y análisis crítico
│   ├── FUENTES.md                              # 57 referencias U1 + 77 referencias U2 (APA 7)
│   ├── articulos/
│   │   └── CATALOGO_40_ARTICULOS.md            # Catálogo de los 40 artículos con DOI y aporte
│   └── matriz_revision.xlsx                    # Matriz comparativa en Excel de los 40 estudios
│
├── diseno/                                     # 2. Diseño arquitectónico y de seguridad
│   ├── Informe_U2_Diseno_RustDesk.pdf          # Informe completo de Diseño (51 páginas)
│   ├── arquitectura/ARQUITECTURA.md            # Arquitectura de 5 capas, secuencia y modelo ER
│   ├── diagramas/RED_Y_DESPLIEGUE.md           # Topología WireGuard, subredes L3 y firewall
│   ├── seguridad/DISENO_SEGURIDAD.md           # Zonas Z0–Z4, 12 riesgos STRIDE y 18 controles ISO/NIST
│   ├── requerimientos/REQUERIMIENTOS.md        # 14 RF y 12 RNF con verificación en producción
│   ├── plan_pruebas/PLAN_PRUEBAS.md            # Casos CP-01 a CP-18, TCE y aceptación TAM
│   └── plan_implementacion/PLAN_IMPLEMENTACION.md # Ejecución de actividades A01–A15 + Hito H1
│
├── implementacion/                             # 3. Implementación funcional y evidencias reales
│   ├── codigo/                                 # Código fuente principal (agent.py, main.py)
│   ├── scripts/                                # Scripts de despliegue, hardening VPN y compilación .EXE
│   ├── configuraciones/                        # Docker Compose seguro, Caddyfile, nftables, WireGuard
│   └── evidencias/                             # 58/58 tests, métricas VPS, CSV sesiones y bitácora SHA-256
│
├── manuales/                                   # 4. Documentación técnica y de usuario
│   ├── usuario/MANUAL_USUARIO.md               # Guía por rol (Supervisor, Admin, Auditor, Trabajador)
│   └── tecnico/
│       ├── MANUAL_TECNICO.md                   # API REST, esquema BD, seguridad, respaldo AES-256
│       └── MANUAL_DESPLIEGUE.md                # Instalación paso a paso en VPS Debian 12 y Windows 11
│
├── presentacion/                               # 5. Sustentación final
│   ├── Presentacion_RustDesk_U2.pdf            # Diapositivas de arquitectura y seguridad
│   └── GUION_SUSTENTACION_FINAL_25MIN.md       # Libreto cronometrado (5m Inv + 5m Diseño + 10m Vivo + 5m Q&A)
│
├── client/                                     # Paquete ejecutable del agente Windows + PyInstaller
├── server/                                     # Paquete ejecutable Docker del servidor + suite de tests
├── site/ + index.html                          # Sitio Web del Proyecto (GitHub Pages · Bootstrap 5.3)
└── README.md
```

---

## Resultados Verificados (Pruebas y Piloto Real en VPS)

| Indicador | Meta de Diseño | Resultado Obtenido | Evidencia |
| :--- | :---: | :---: | :--- |
| **Pruebas automatizadas (API, RBAC, SHA-256, Agente)** | 100 % | **`58 / 58` OK** | [`salida_pruebas_automatizadas.txt`](implementacion/evidencias/salida_pruebas_automatizadas.txt) |
| **Puertos públicos expuestos en el VPS** | Solo `51820/UDP` | **`1` (`51820/UDP` WireGuard)** | [`nftables.conf`](implementacion/configuraciones/nftables.conf) |
| **Estaciones Windows 11 reales conectadas por VPN** | 5 hogares | **5 hogares activos simultáneos** | [`RESULTADOS_PILOTO_VPS.md`](implementacion/evidencias/RESULTADOS_PILOTO_VPS.md) |
| **Latidos reales ingeridos por HTTPS TLS 1.3** | Continua | **`3 495` registros (`0` pérdidas)** | [`RESULTADOS_PILOTO_VPS.md`](implementacion/evidencias/RESULTADOS_PILOTO_VPS.md) |
| **Sesiones remotas RustDesk correlacionadas con Sysmon** | 100 % | **2 sesiones reales (`29` y `89` eventos Sysmon)** | [`sesiones_piloto_reales.csv`](implementacion/evidencias/sesiones_piloto_reales.csv) |
| **Bitácora forense encadenada SHA-256 y capturas** | 100 % íntegra | **`28/28` bloques válidos · `9` capturas SHA-256** | [`verificacion_bitacora_sha256.json`](implementacion/evidencias/verificacion_bitacora_sha256.json) |
| **Consumo del agente en Windows 11** | $< 1.5\%$ CPU · $< 35$ MB | **`0.047 %` CPU · `31.6 MB` RAM** | [`PLAN_PRUEBAS.md`](diseno/plan_pruebas/PLAN_PRUEBAS.md) |
| **Consumo total del stack en VPS Debian 12 (4 contenedores)** | $< 512$ MiB RAM | **`59.8 MiB` arranque · `103.7 MiB` tras 72 h** | [`RESULTADOS_PILOTO_VPS.md`](implementacion/evidencias/RESULTADOS_PILOTO_VPS.md) |
| **Viabilidad económica (horizonte 3 años, tasa 10 %)** | VAN $> 0$ | **VAN `S/ 1 599.39` · TIR `55.7 %` · B/C `1.43`** | [`Informe_U2_Diseno_RustDesk.pdf`](diseno/Informe_U2_Diseno_RustDesk.pdf) |

---

## Ejecución Rápida

### 1. Ejecutar las 58 pruebas automatizadas (local)
```bash
pip install -r server/requirements.txt -r client/requirements.txt httpx
python server/tests/test_api.py
```

### 2. Despliegue endurecido en VPS Debian 12 (WireGuard + Caddy TLS 1.3 + `nftables`)
Consulte la guía detallada en [`manuales/tecnico/MANUAL_DESPLIEGUE.md`](manuales/tecnico/MANUAL_DESPLIEGUE.md#33b-modo-endurecido-con-wireguard--caddy-tls-13--nftables-producción--vps):
```bash
cd server
sudo chmod 600 /etc/wireguard/wg0.conf && sudo systemctl enable --now wg-quick@wg0
chmod +x infra/setup_vpn_hardening.sh && ./infra/setup_vpn_hardening.sh
sudo docker compose -f docker-compose.secure.yml up -d --build
```
El panel forense queda publicado exclusivamente dentro de la VPN en **`https://10.50.10.1`**.

### 3. Ejecución del Agente en Windows 10/11
Edite [`client/config.ini`](client/config.ini) (`host = 10.50.10.1`, `port = 443`, `protocol = https`, `ca_cert = caddy_root.crt`) y ejecute `RustDeskTelemetryAgent.exe` (compilable con [`client/build_exe.bat`](client/build_exe.bat)) o directamente con Python:
```powershell
python client\agent.py
```
