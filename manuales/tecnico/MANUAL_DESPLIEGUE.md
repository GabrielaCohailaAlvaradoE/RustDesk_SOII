# Manual de Despliegue

**Proyecto:** Tracking and Analyzing Remote Desktop Connection Logs using RustDesk
**Curso:** Sistemas Operativos II — Universidad Privada de Tacna

> **Alcance de este manual.** Documenta los dos perfiles operativos implementados en este repositorio:
> 1. **Perfil de Producción Endurecido (Unidad III — desplegado en el VPS Debian 12, ver § 3.3b):** VPN **WireGuard** (`UDP 51820` como único puerto público), firewall **`nftables`** (`policy drop` e `ip_forward = 0`), proxy **Caddy TLS 1.3** (`https://10.50.10.1`), API FastAPI con **Argon2id + RBAC** en `127.0.0.1:8000` y `hbbs`/`hbbr` con llave **Ed25519** obligatoria.
> 2. **Perfil de Laboratorio Local (`docker-compose.yml`, ver § 3.2):** despliegue rápido en red privada/VM aislada sin VPN para pruebas locales. Nunca exponga el puerto `8000/TCP` directamente a Internet.

---

## 1. Componentes

| Componente | Dónde corre | Qué hace |
| --- | --- | --- |
| `hbbs` | Servidor Debian 12 (Docker) | Servidor de ID y señalización de RustDesk (puertos 21115–21116/TCP y 21116/UDP) |
| `hbbr` | Servidor Debian 12 (Docker) | Servidor de retransmisión (*relay*) de RustDesk (puerto 21117/TCP) |
| `api-dashboard` | Servidor Debian 12 (Docker) | API FastAPI de ingesta + dashboard web de supervisión (puerto 8000/TCP) |
| Agente de telemetría | Cada estación Windows | Envía inactividad, ventana activa, CPU/RAM, estado de RustDesk y eventos de Sysmon; toma capturas bajo demanda |
| Cliente RustDesk | Cada estación Windows | Cliente oficial configurado contra el servidor propio |

```mermaid
flowchart LR
    subgraph W["Estación Windows"]
        RD["Cliente RustDesk"]
        AG["Agente de telemetría<br/>(agent.py / .exe)"]
        SY["Sysmon"]
        SY --> AG
        RD -. "log de sesión" .-> AG
    end
    subgraph S["Servidor Debian 12 (Docker)"]
        HBBS["hbbs<br/>21115-21116"]
        HBBR["hbbr<br/>21117"]
        API["API FastAPI + Dashboard<br/>8000"]
        DB[("SQLite<br/>+ capturas")]
        API --> DB
    end
    RD -- "ID / relay" --> HBBS
    RD -- "relay" --> HBBR
    AG -- "HTTP POST + Bearer token" --> API
    SUP["Supervisor<br/>(navegador)"] -- "usuario y contraseña" --> API
    API -. "alertas (opcional)<br/>HTTPS saliente" .-> TG["Bot de Telegram<br/>(celular del supervisor)"]
```

---

## 2. Requisitos

**Servidor**
- Debian 12 (máquina virtual o VPS) con 1 vCPU, 2 GiB de RAM y 10 GiB libres como mínimo.
- Usuario con `sudo` y acceso a internet para instalar Docker.
- IP fija o conocida dentro de la red del laboratorio.

**Estaciones Windows**
- Windows 10/11 de 64 bits.
- Python 3.10 o superior (solo si se ejecuta `agent.py` sin compilar).
- [RustDesk](https://rustdesk.com/) (cliente oficial).
- [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) (opcional, para eventos EID 1 y EID 11).

---

## 3. Despliegue del servidor (Debian 12)

### 3.1. Obtener el código

```bash
sudo apt-get update && sudo apt-get install -y git
git clone https://github.com/GabrielaCohailaAlvaradoE/RustDesk_SOII.git
cd RustDesk_SOII/server
```

### 3.2. Ejecutar el script de despliegue

```bash
chmod +x deploy_debian.sh
./deploy_debian.sh
```

El script realiza, en orden:

1. Actualiza los paquetes del sistema.
2. Instala Docker Engine y el plugin `docker compose` si no están instalados.
3. Abre en el firewall UFW los puertos `21115:21119/tcp`, `21116/udp`, `8000/tcp` y `22/tcp`.
4. Crea las carpetas `data/`, `db_data/` y `screenshots/`.
5. Genera `server/.env` con el usuario `supervisor` y una **contraseña aleatoria** para el dashboard (si el archivo ya existe, lo reutiliza).
6. Construye y levanta los contenedores `rustdesk-hbbs`, `rustdesk-hbbr` y `rustdesk-audit-api`.

> Si se ejecuta en Windows y luego se copia el repositorio a Debian, asegúrate de que `deploy_debian.sh` tenga finales de línea LF (`sed -i 's/\r$//' deploy_debian.sh`).

### 3.3. Configurar las credenciales (opcional)

Las credenciales se leen de `server/.env`. Para elegirlas a mano, parte de la plantilla:

```bash
cp .env.example .env
nano .env          # cambia DASHBOARD_PASSWORD (y API_TOKEN si lo deseas)
chmod 600 .env
sudo docker compose up -d   # aplica los cambios
```

| Variable | Uso | Valor por defecto |
| --- | --- | --- |
| `DASHBOARD_USER` / `DASHBOARD_PASSWORD` | Credenciales del rol **supervisor** (verificadas con Argon2id) | `supervisor` / aleatoria si falta |
| `ADMIN_USER` / `ADMIN_PASSWORD` | Credenciales del rol **admin** (opcional; sin acceso a capturas) | `admin` / vacío (desactivado) |
| `AUDITOR_USER` / `AUDITOR_PASSWORD` | Credenciales del rol **auditor** (opcional; solo lectura forense) | `auditor` / vacío (desactivado) |
| `MAX_LOGIN_ATTEMPTS` / `LOCKOUT_SECONDS` | Protección contra fuerza bruta (bloqueo HTTP 429) | `5` intentos / `300` s |
| `API_TOKEN` | Token *Bearer* que deben enviar los agentes (`deploy_debian.sh` genera uno aleatorio) | `SECRET_TOKEN_UPT_2026` (cámbialo y usa el mismo valor en `config.ini`) |
| `OFFLINE_AFTER_SECONDS` | Segundos sin reportes para marcar una estación como **Sin señal** | `60` |
| `IDLE_ALERT_SECONDS` | Segundos sin teclado ni mouse, durante una sesión remota, que generan una alerta | `600` (10 min) |
| `DISPLAY_UTC_OFFSET` | Zona horaria de los mensajes de Telegram | `-5` (Perú) |
| `TELEGRAM_BOT_TOKEN` | Token del bot de Telegram (opcional, ver 3.5) | vacío = Telegram desactivado |
| `TELEGRAM_CHAT_ID` | Chat que recibe las alertas y desde el que se aceptan comandos | vacío = Telegram desactivado |

### 3.3b. Modo endurecido con WireGuard + Caddy TLS 1.3 + nftables (producción / VPS)

Para desplegar sobre un VPS real siguiendo la arquitectura de la Unidad II (sin exponer `8000/TCP` ni RustDesk a internet). **Respeta el orden**: el paso 3 deja UDP 51820 como único puerto público, así que si se ejecuta antes de tener la VPN funcionando se pierde el acceso SSH al servidor.

1. **WireGuard primero.** Instala WireGuard (`sudo apt-get install -y wireguard`), completa `/etc/wireguard/wg0.conf` a partir de `server/infra/wg0.conf.example` y levántalo:
   ```bash
   sudo chmod 600 /etc/wireguard/wg0.conf
   sudo systemctl enable --now wg-quick@wg0
   ```
2. **Comprueba el acceso por la VPN.** Desde el equipo de administración (segmento `10.50.99.0/24`), conectado a WireGuard, entra con `ssh usuario@10.50.10.1`.
3. **Endurece la red.** El script instala `nftables`, reemplaza UFW, fija `net.ipv4.ip_forward = 0` (y `"ip-forward": false` en Docker) y deja `UDP 51820` como único puerto público. Se niega a continuar si `wg0` no existe y pide confirmar el paso 2:
   ```bash
   chmod +x infra/setup_vpn_hardening.sh
   ./infra/setup_vpn_hardening.sh
   ```
4. **Levanta el stack endurecido.** Todos los servicios usan la red del host: la API escucha solo en `127.0.0.1:8000`, Caddy publica HTTPS/TLS 1.3 en `10.50.10.1:443` y nftables solo deja llegar a RustDesk por `wg0`. Requiere `API_TOKEN` y `DASHBOARD_PASSWORD` en `server/.env`:
   ```bash
   sudo docker compose -f docker-compose.secure.yml up -d --build
   ```
5. **Configura los agentes para HTTPS.** Caddy usa su propia CA interna. Copia el certificado raíz a cada estación, junto a `config.ini`:
   ```bash
   sudo cat caddy_data/caddy/pki/authorities/local/root.crt
   ```
   En `config.ini` de cada estación:
   ```ini
   [SERVER]
   host = 10.50.10.1
   port = 443
   protocol = https
   ca_cert = root.crt
   ```
   El dashboard se abre en `https://10.50.10.1`. El navegador mostrará una advertencia mientras ese `root.crt` no se importe como CA de confianza en el equipo del supervisor.

### 3.4. Verificar el servidor

```bash
sudo docker compose ps                       # los tres contenedores en estado "running"
cat .env                                     # usuario y contraseña del dashboard
cat data/id_ed25519.pub                      # llave pública de RustDesk para los clientes
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:8000/            # debe responder 401
curl -s -o /dev/null -w "%{http_code}\n" -u supervisor:CLAVE http://localhost:8000/   # debe responder 200
```

Abre `http://<IP_DEBIAN>:8000` en un navegador: debe pedir usuario y contraseña.

### 3.5. Alertas por Telegram (opcional)

El servidor puede avisar al supervisor por Telegram cuando una estación **inicia o termina una sesión remota**, queda **sin señal**, permanece **inactiva durante una sesión** o cuando alguien **pide una captura**. El bot además responde a los comandos `/estado`, `/sesiones` y `/ayuda`.

> **Privacidad:** a Telegram solo se envían metadatos (estación, tipo de evento, hora y el motivo de las capturas). Nunca se envían capturas de pantalla ni títulos de ventana, y desde Telegram **no** se pueden pedir capturas: eso solo se hace en el dashboard, con motivo obligatorio.

1. **Crear el bot.** En Telegram, abre una conversación con **@BotFather**, envía `/newbot` y sigue las instrucciones (nombre y usuario terminado en `bot`). BotFather responde con un **token** del tipo `123456789:AA...`.
2. **Obtener el id del chat.**
   - Para recibir las alertas en un chat privado: envía cualquier mensaje a tu bot.
   - Para recibirlas en un grupo del equipo: agrega el bot al grupo y escribe `/ayuda` en él.

   Luego abre en el navegador `https://api.telegram.org/bot<TOKEN>/getUpdates` y copia el número de `"chat":{"id": ...}`. En los grupos es negativo, por ejemplo `-1001234567890`.
3. **Configurar el servidor.** Agrega ambos valores a `server/.env`:

   ```bash
   TELEGRAM_BOT_TOKEN=123456789:AA...
   TELEGRAM_CHAT_ID=-1001234567890
   ```

4. **Aplicar y comprobar:**

   ```bash
   sudo docker compose up -d
   sudo docker compose logs api-dashboard | grep TELEGRAM   # "[TELEGRAM] Alertas y comandos activados."
   ```

   En el dashboard aparece **Telegram: activo** y el botón **Probar Telegram**, que envía un mensaje de prueba. También puedes escribir `/estado` al bot.

El servidor necesita **salida HTTPS (443/TCP) hacia `api.telegram.org`**; no hace falta abrir ningún puerto de entrada. El bot solo atiende al chat configurado e ignora mensajes de cualquier otro.

> Guarda el token como una contraseña: quien lo tenga puede controlar el bot. Si se filtra, revócalo en @BotFather con `/revoke`.

---

## 4. Despliegue en las estaciones Windows

### 4.1. Cliente RustDesk

1. Instala el cliente oficial de RustDesk.
2. Abre **Ajustes → Red → Servidor de ID/Relay** y completa:
   - **Servidor de ID:** `<IP_DEBIAN>`
   - **Servidor de Relay:** `<IP_DEBIAN>`
   - **Key:** el contenido de `server/data/id_ed25519.pub`.
3. Guarda los cambios y comprueba que el estado indique **"Listo"**.

### 4.2. Sysmon (opcional, recomendado)

Desde PowerShell **como administrador**, en la carpeta donde descomprimiste Sysmon:

```powershell
.\Sysmon64.exe -accepteula -i
```

> Leer el registro `Microsoft-Windows-Sysmon/Operational` requiere privilegios de administrador. Si el agente corre sin ellos, simplemente envía la lista de eventos vacía.

### 4.3. Configurar el agente (`client/config.ini`)

| Sección | Clave | Descripción |
| --- | --- | --- |
| `[SERVER]` | `host`, `port`, `protocol` | Dirección de la API (por ejemplo `192.168.1.100`, `8000`, `http`) |
| `[SERVER]` | `api_token` | Debe coincidir con `API_TOKEN` del servidor |
| `[CLIENT]` | `client_id` | Identificador de la estación: solo letras, números, `_` y `-` (por ejemplo `CLIENT_05_LOPEZ`) |
| `[CLIENT]` | `student_name` | Nombre que se muestra en el dashboard |
| `[TELEMETRY]` | `heartbeat_interval` | Segundos entre envíos (por defecto 5) |
| `[TELEMETRY]` | `idle_threshold_seconds` | Segundos sin teclado ni mouse para considerar la estación inactiva (por defecto 60) |
| `[TELEMETRY]` | `enable_sysmon` | `true` / `false` |
| `[TELEMETRY]` | `auto_screenshot_interval` | `0` = solo capturas bajo demanda (**valor recomendado**, Ley N° 31572) |
| `[TELEMETRY]` | `screenshot_quality` | Calidad JPEG de 1 a 100 (por defecto 65) |
| `[PRIVACY]` | `work_hours_start`, `work_hours_end` | Horario (hora local) en el que se permiten capturas (por defecto 08:00–18:00) |
| `[PRIVACY]` | `notify_on_capture` | Mostrar aviso al trabajador en cada captura (por defecto `true`) |

### 4.4. Ejecutar el agente

**Opción A — con Python**

```powershell
cd RustDesk_SOII\client
pip install -r requirements.txt
python agent.py
```

**Opción B — ejecutable portable (sin Python en la estación)**

En un equipo con Python, ejecuta `client\build_exe.bat`. El resultado queda en `client\dist\RustDeskTelemetryAgent\`, con `config.ini` copiado junto al `.exe`. Copia esa carpeta completa a la estación (por ejemplo a `C:\RustDeskAgent\`), edita `config.ini` y ejecuta `RustDeskTelemetryAgent.exe`.

El agente busca `config.ini` y escribe `agent_activity.log` y `offline_buffer.db` **en su propia carpeta**, sin importar desde dónde se lance.

### 4.5. Arranque automático al iniciar sesión

El agente debe correr **en la sesión del usuario** (no como servicio) para poder medir la inactividad, leer la ventana activa y mostrar el aviso de captura. Desde PowerShell como administrador:

```powershell
schtasks /Create /TN "RustDeskTelemetryAgent" /TR "C:\RustDeskAgent\RustDeskTelemetryAgent.exe" /SC ONLOGON /RL HIGHEST
```

Para quitarlo: `schtasks /Delete /TN "RustDeskTelemetryAgent" /F`.

---

## 5. Verificación de extremo a extremo

1. Con el agente en marcha, `agent_activity.log` debe mostrar líneas `OK | Inactivo: ...`.
2. En el dashboard aparece la tarjeta de la estación, que se actualiza cada 3 segundos.
3. Si dejas el teclado y el mouse quietos más de `idle_threshold_seconds`, la inactividad se muestra en rojo.
4. Al iniciar una sesión de RustDesk hacia la estación, la etiqueta cambia a **"Sesión Remota Activa"**. Al terminarla, la sesión aparece con su duración en el botón **Sesiones** (y, si Telegram está activo, llegan los avisos de inicio y fin).
5. Cierra el agente durante más de `OFFLINE_AFTER_SECONDS`: la tarjeta pasa a **"Sin señal"** (y llega el aviso por Telegram). Al volver a abrirlo, regresa a **"En línea"**.
6. Pulsa **Captura**, escribe un motivo y confirma: en el siguiente ciclo la estación muestra el aviso y la imagen aparece en **Galería**.
7. Detén el contenedor de la API (`sudo docker compose stop api-dashboard`) durante un minuto y vuelve a iniciarlo: el log del agente indica que guardó los registros en el búfer offline y luego que los sincronizó.

---

## 6. Operación y mantenimiento

| Tarea | Comando |
| --- | --- |
| Ver logs de la API | `sudo docker compose logs -f api-dashboard` |
| Reiniciar servicios | `sudo docker compose restart` |
| Actualizar el código | `git pull && sudo docker compose up -d --build` |
| Respaldar datos | Copiar `server/db_data/`, `server/screenshots/` y `server/data/` (contiene la llave privada de RustDesk: protégela) |
| Detener todo | `sudo docker compose down` |

---

## 7. Solución de problemas

| Síntoma | Causa probable | Solución |
| --- | --- | --- |
| El agente registra `Servidor Debian no responde` | IP o puerto incorrectos, o firewall | Revisa `host`/`port` en `config.ini` y `sudo ufw status` en el servidor |
| El agente registra `HTTP 403` | `api_token` distinto del `API_TOKEN` del servidor | Iguala ambos valores |
| El agente registra `HTTP 422` | `client_id` con caracteres no permitidos | Usa solo letras, números, `_` y `-` |
| El dashboard pide la contraseña una y otra vez | Credenciales incorrectas | Revisa `server/.env` y reinicia con `docker compose up -d` |
| No llegan eventos de Sysmon | Sysmon no instalado o agente sin privilegios de administrador | Instala Sysmon y ejecuta el agente con privilegios elevados |
| La captura no se toma | Fuera del horario configurado en `[PRIVACY]` | Es el comportamiento esperado (desconexión digital); el log lo indica |
| El dashboard dice **Telegram: desactivado** | Falta `TELEGRAM_BOT_TOKEN` o `TELEGRAM_CHAT_ID`, o no se reinició el contenedor | Revisa `server/.env` y ejecuta `sudo docker compose up -d` |
| No llegan mensajes a Telegram | Token o id de chat incorrectos, o el servidor no tiene salida a internet | Revisa `docker compose logs api-dashboard` (líneas `[TELEGRAM]`) y prueba `curl https://api.telegram.org` desde el servidor |
| El bot no responde a `/estado` | El mensaje se envió desde un chat distinto a `TELEGRAM_CHAT_ID` | Escribe desde el chat o grupo configurado |
| RustDesk no muestra "Listo" | Llave pública o IP incorrectas, o puertos 21115–21117 cerrados | Revisa `data/id_ed25519.pub` y las reglas de UFW |
