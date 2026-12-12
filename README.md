# Tracking and Analyzing Remote Desktop Connection Logs using RustDesk

**Curso:** Sistemas Operativos II  
**Institución:** Universidad Privada de Tacna  
**Docente:** Ing. Renzo Taco Coayla  

**Sitio web del proyecto (GitHub Pages):** https://gabrielacohailaalvaradoe.github.io/RustDesk_SOII/
Incluye los informes, la presentación, el manual de despliegue, el manual de usuario, el código fuente y las evidencias.

## Integrantes del Proyecto
1. Cohaila Alvarado, Gabriela Estefania (2022075746)
2. Lanchipa Salinas, Alessandro Giuseppe (2023077278)
3. Alvarado Urbano, Saul Jose (2023078332)
4. Calderon Rodriguez, Juan Carlos (2025001420)
5. Lopez Ojeda, Keyla Noelia (2023078690)
6. Esteban Ramos, Ana Cecilia (2023078688)

---

## Descripción del Proyecto

Proyecto académico para diseñar e implementar una plataforma autohospedada de trazabilidad de sesiones remotas con **RustDesk**, correlacionada con telemetría de Windows. **Estado:** el código alojado aquí es el borrador de la Unidad I; el informe de Unidad II especifica una arquitectura revisada **prevista para la Unidad III**, que todavía no debe darse por desplegada o validada. 

A diferencia de las soluciones comerciales privativas (AnyDesk, TeamViewer), esta arquitectura combina:
1. **Servidor previsto (Debian 12):** RustDesk Server OSS (`hbbs`/`hbbr`), API FastAPI, PostgreSQL y proxy Caddy con TLS 1.3; acceso remoto restringido a la VPN WireGuard. El uso de Ed25519 corresponde a claves de autenticación, no a una afirmación de cifrado Ed25519.
2. **Estaciones Windows previstas:** cinco estaciones Windows 11 con RustDesk, Sysmon (EID 1 y 11, además de eventos 4/16 de estado) y un agente separado en servicio y asistente de sesión. La inactividad se obtiene con `GetLastInputInfo`, sin registrar pulsaciones ni contenido de teclado. Las capturas requieren motivo, horario autorizado y aviso visible.
3. **Privacidad por diseño:** se proyectan retenciones diferenciadas, roles RBAC y TOTP para el dashboard, sin captura de cámara ni teclado. Fuera del horario autorizado solo se prevén metadatos de sesión. La conformidad normativa debe verificarse durante la implementación y no se afirma como certificada.

---

## Estructura del Repositorio

```text
├── client/                     # Agente de telemetría para estaciones Windows
│   ├── agent.py                # Script principal (inactividad, Sysmon, capturas)
│   ├── config.ini              # Archivo de configuración (IP, Token, ID alumno)
│   ├── build_exe.bat           # Compilador a ejecutable portable .EXE
│   └── requirements.txt        # Dependencias del cliente
│
├── server/                     # Servidor central en Linux Debian 12
│   ├── docker-compose.yml      # Despliegue de RustDesk (hbbs/hbbr) y API
│   ├── main.py                 # Backend FastAPI + Dashboard Web HTML5
│   ├── Dockerfile              # Contenedor Docker de la API
│   ├── deploy_debian.sh        # Script automatizado de despliegue en Debian 12
│   └── requirements.txt        # Dependencias del servidor
│
├── docs/                       # Documentación (índice en docs/README.md)
│   ├── arquitectura/           # Arquitectura lógica, flujo y modelo de datos
│   ├── diagramas/              # Red, firewall y despliegue
│   ├── seguridad/              # Riesgos, controles y permisos
│   ├── requerimientos/         # RF y RNF con su estado
│   ├── plan_pruebas/           # Casos CP-01 a CP-18, TCE y TAM
│   ├── investigacion/          # Matriz de revisión (Excel) y fuentes APA
│   ├── evidencias/             # Resultados de las pruebas automatizadas
│   ├── MANUAL_TECNICO.md       # Manual técnico
│   ├── MANUAL_DESPLIEGUE.md    # Manual de despliegue
│   └── MANUAL_USUARIO.md       # Manual de usuario
├── site/ + index.html          # Sitio web del proyecto (GitHub Pages)
├── INFORME_CIENTIFICO_01_RUSTDESK.md  # Informe formal completo con normas APA 7
├── SECCION_3_METODOLOGIA.md           # Metodología y matriz de los 40 artículos
├── Informe_U2_Diseno_RustDesk.pdf     # Informe de diseño (Unidad II)
├── Presentacion_RustDesk_U2.pdf       # Presentación de la Unidad II
└── .gitignore                  # Exclusión de temporales, bases de datos y logs
```

---

## Documentación

Índice completo: [docs/README.md](docs/README.md).

| Entregable | Documento |
| --- | --- |
| Investigación | [Informe U1](INFORME_CIENTIFICO_01_RUSTDESK.md) · [Metodología](SECCION_3_METODOLOGIA.md) · [Matriz de revisión](docs/investigacion/matriz_revision.xlsx) · [Fuentes APA](docs/investigacion/FUENTES.md) |
| Diseño | [Informe U2](Informe_U2_Diseno_RustDesk.pdf) · [Arquitectura](docs/arquitectura/ARQUITECTURA.md) · [Red y despliegue](docs/diagramas/RED_Y_DESPLIEGUE.md) · [Seguridad](docs/seguridad/DISENO_SEGURIDAD.md) · [Requerimientos](docs/requerimientos/REQUERIMIENTOS.md) · [Plan de pruebas](docs/plan_pruebas/PLAN_PRUEBAS.md) |
| Implementación | [Manual técnico](docs/MANUAL_TECNICO.md) · [Manual de despliegue](docs/MANUAL_DESPLIEGUE.md) · [Manual de usuario](docs/MANUAL_USUARIO.md) · [Evidencias de pruebas](docs/evidencias/salida_pruebas_automatizadas.txt) |

---

## Estado de la arquitectura: Unidad I frente a Unidad III

| Aspecto | Código actual del repositorio | Diseño de Unidad II (objetivo completo U3) |
| --- | --- | --- |
| Dashboard/API | FastAPI + SQLite WAL; Argon2id, **RBAC (supervisor / admin / auditor)**, bloqueo tras 5 intentos fallidos, filtros por fecha y exportación CSV/JSON | Caddy + TLS 1.3 en TCP 443 dentro de WireGuard; PostgreSQL y TOTP |
| Red y acceso remoto | Laboratorio HTTP (`docker-compose.yml`) + **perfil endurecido listo** (`docker-compose.secure.yml`, `Caddyfile`, `server/infra/wg0.conf.example`, `nftables.conf`, `ip_forward=0`) | Despliegue piloto completo con 5 estaciones sobre WireGuard (UDP 51820) |
| RustDesk | Servicios `hbbs`/`hbbr` (laboratorio o enlazados solo a `10.50.10.1` en modo seguro); detector incremental usuario+servicio en el agente | Correlación adicional con logs directos de `hbbs`/`hbbr` |
| Datos y auditoría | **Bitácora encadenada SHA-256** (`audit_log`) verificable desde el dashboard + **hash SHA-256 por captura** (detecta alteración en disco) | Migración a PostgreSQL 16 y respaldo automatizado 3-2-1 cifrado con AES-256 |
| Capturas | Solo bajo demanda, con motivo obligatorio, aviso visible, horario 08:00–18:00 y bloqueo RBAC al rol `admin` | Además: retención diferenciada automatizada |
| Sesiones y correlación | Tabla `remote_sessions` (inicio, fin, duración); Sysmon EID 1/11 sin duplicados por `RecordId`; búfer offline FIFO WAL; estado **Sin señal** tras 60 s | Correlación con ventanas temporales en PostgreSQL |
| Alertas | Bot de Telegram opcional: inicio/fin de sesión, sin señal, inactividad en sesión y capturas pedidas; comandos `/estado` y `/sesiones`; solo metadatos | Alertas dentro de la red del proyecto |

**Importante:** el código y los comandos siguientes corresponden al borrador de Unidad I y **no implementan ni demuestran** todos los controles de la arquitectura de Unidad II. No exponer `8000/TCP` ni los puertos de RustDesk directamente a internet. La implementación integral, las pruebas de seguridad, el despliegue con cinco estaciones y el cumplimiento de los criterios de aceptación quedan **pendientes para la Unidad III**.

## Guía de ejecución del borrador de Unidad I (solo laboratorio aislado)

### 1. Servidor (Linux Debian 12)
```bash
cd server
chmod +x deploy_debian.sh
./deploy_debian.sh
```
En este **borrador de laboratorio**, el dashboard HTTP puede exponerse en `http://<IP_DEBIAN>:8000` según el despliegue heredado. **No es la configuración aprobada para producción ni para la Unidad III.** En el diseño objetivo, el acceso al dashboard será por **HTTPS/TLS 1.3, TCP 443, únicamente a través de WireGuard**, sin publicación pública de la API ni PostgreSQL.

El dashboard del borrador pide usuario y contraseña (HTTP Basic).
El script genera `server/.env` con una contraseña aleatoria (`cat server/.env` para verla); también puede crearse a mano a partir de `server/.env.example`.

### Alertas por Telegram (opcional)
Si se definen `TELEGRAM_BOT_TOKEN` y `TELEGRAM_CHAT_ID` en `server/.env`, el servidor avisa al supervisor cuando una estación inicia o termina una sesión remota, queda sin señal, permanece inactiva durante una sesión o recibe una orden de captura, y responde a `/estado` y `/sesiones`. Solo se envían metadatos: nunca capturas ni títulos de ventana. Telegram es un servicio externo, por lo que esta función es opcional y está desactivada por defecto. Los pasos están en el [Manual de Despliegue](docs/MANUAL_DESPLIEGUE.md#35-alertas-por-telegram-opcional).

### Política de capturas de pantalla (Ley N° 31572)
* **Solo bajo demanda:** las capturas automáticas están desactivadas por defecto (`auto_screenshot_interval = 0`).
* **Motivo obligatorio:** el supervisor debe escribir un motivo (mínimo 10 caracteres), que queda registrado junto con la captura y el usuario que la pidió.
* **Aviso visible:** el trabajador ve un mensaje en pantalla con el motivo cada vez que se toma una captura.
* **Horario laboral:** el agente rechaza capturas fuera de `work_hours_start`–`work_hours_end` (sección `[PRIVACY]` de `config.ini`, por defecto 08:00–18:00).

### 2. Clientes (Estaciones Windows)
1. Instalar el cliente oficial de **RustDesk** y configurar la IP del servidor Debian y la llave pública Ed25519.
2. Configurar `client/config.ini` con la IP del servidor y el identificador nominal del estudiante.
3. Ejecutar el agente:
   ```bash
   pip install -r client/requirements.txt
   python client/agent.py
   ```
   *(O compilar con `client/build_exe.bat` para generar el `.exe` portable sin requerir Python).*
