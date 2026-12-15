# Guion Oficial de Sustentación Final (25 Minutos — 6 Integrantes)

**Proyecto:** Tracking and Analyzing Remote Desktop Connection Logs using RustDesk  
**Curso:** Sistemas Operativos II · Ciclo 2026-II · Universidad Privada de Tacna  
**Docente / Jurado:** Ing. Renzo Alberto Taco Coayla

## Distribución Oficial de Tiempos (Rúbrica del Curso)

| Bloque | Tiempo | Responsable(s) Sugerido(s) | Contenido Clave |
| :--- | :---: | :--- | :--- |
| **1. Investigación realizada** | **5 min** | Gabriela Cohaila · Ana Esteban | Problema forense, justificación legal (Ley N.° 31572) y RSL PRISMA de 40 artículos en 4 ejes |
| **2. Diseño propuesto** | **5 min** | Juan Carlos Calderón · Keyla López | Arquitectura en 5 capas, red WireGuard + `nftables` (`ip_forward=0`), zonas Z0–Z4, RBAC, Argon2id y SHA-256 |
| **3. Implementación en vivo** | **10 min** | Saúl Alvarado · Alessandro Lanchipa | Demo real en VPS (`https://10.50.10.1`): conexión RustDesk en vivo, correlación Sysmon, captura con aviso, RBAC 403, cadena SHA-256 y Telegram |
| **4. Preguntas del jurado** | **5 min** | Todo el equipo | Banco de respuestas técnicas rápidas con respaldo de autores y métricas medidas |

---

## Bloque 1 — Investigación Realizada (00:00 – 05:00)

### 1.1. Apertura y Problema (00:00 – 02:15 · Gabriela Cohaila)
> «Buenas tardes, ingeniero y compañeros. Presentamos la entrega final de nuestro proyecto **"Tracking and Analyzing Remote Desktop Connection Logs using RustDesk"**.
>
> En el teletrabajo moderno, herramientas comerciales como AnyDesk o TeamViewer resuelven la conectividad, pero dejan un **vacío forense crítico**: como demostraron **García Pañeda et al. (2024)** y **Manson (2022)**, sus registros locales apenas indican que existió una sesión, sin detallar qué procesos se ejecutaron ni qué archivos se crearon, y además residen en el propio equipo del usuario donde pueden borrarse. Por otro lado, los softwares de vigilancia comercial caen en prácticas invasivas (*keyloggers* o capturas ocultas) que vulneran la **Ley N.° 31572 (Ley del Teletrabajo en el Perú)** y la **Ley N.° 29733**.»

### 1.2. Estado del Arte y Tecnologías Analizadas (02:15 – 05:00 · Ana Esteban)
> «Para fundamentar nuestra solución aplicamos la metodología **PRISMA**: de **142 estudios identificados** en Scopus, IEEE Xplore y ACM, seleccionamos **40 artículos científicos** divididos en cuatro ejes:
> 1. **Forense en escritorio remoto:** **Lone y Mir (2019)** respaldan asegurar la cadena de custodia con hashes encadenados SHA-256.
> 2. **Telemetría de host:** **Bai et al. (2021)** advierten que herramientas por captura de pantalla como RustDesk no generan eventos `LogonType 10` de RDP, por lo que integramos **Sysmon EID 1 (procesos) y EID 11 (archivos)** siguiendo a **Smiliotopoulos et al. (2023)**.
> 3. **Correlación multicapa:** **Coppolino et al. (2016)** sustentan cruzar la ventana temporal de la sesión remota con los eventos del sistema operativo.
> 4. **Ética y privacidad:** **Jeske (2022)** demuestra que la supervisión proporcional debe medir solo actividad objetiva (`GetLastInputInfo`, sin capturar teclas) y exigir transparencia al trabajador.»

---

## Bloque 2 — Diseño Propuesto (05:00 – 10:00)

### 2.1. Arquitectura e Infraestructura en VPS Debian 12 (05:00 – 07:30 · Juan Carlos Calderón)
> «Nuestra arquitectura de cinco capas opera sobre un **VPS Cloud con Linux Debian 12**, elegido por estabilidad y bajo consumo: los 4 contenedores juntos consumen apenas **`103.7 MiB` de RAM** tras tres días continuos.
>
> Como las 5 estaciones Windows 11 de nuestros hogares están detrás de routers domésticos con **NAT/CGNAT**, diseñamos una topología en estrella sobre **WireGuard (`UDP 51820`)** con *Split Tunneling* (`AllowedIPs = 10.50.10.0/24`) y `PersistentKeepalive = 25`. Segmentamos la red en tres subredes L3:
> - `10.50.10.0/24`: Servicios centrales en el VPS (`10.50.10.1`), donde corren `hbbs`, `hbbr`, **Caddy con TLS 1.3** y **FastAPI**.
> - `10.50.20.0/24`: Estaciones supervisadas.
> - `10.50.99.0/24`: Gestión administrativa.
>
> Y desactivamos el reenvío en el kernel (`net.ipv4.ip_forward = 0`), impidiendo cualquier movimiento lateral entre estaciones.»

### 2.2. Seguridad en Profundidad y Viabilidad (07:30 – 10:00 · Keyla López)
> «Evaluamos **12 riesgos STRIDE** (ISO/IEC 27005 y NIST SP 800-30) e implementamos controles en 5 zonas de confianza (`Z0` a `Z4`):
> - **En red (`Z1–Z2`):** `nftables` con política `drop` deja a `UDP 51820` como **único puerto público** del VPS. La API FastAPI escucha solo en `127.0.0.1:8000` detrás de Caddy TLS 1.3.
> - **En aplicación (`Z3`):** Contraseñas con **Argon2id (RFC 9106)**, bloqueo automático HTTP `429` al quinto intento fallido y **RBAC de 3 roles**: el `supervisor` opera y solicita capturas con motivo; el `admin` técnico gestiona infraestructura pero recibe **`403 Forbidden`** si intenta ver capturas; y el `auditor` verifica y exporta evidencia en modo solo lectura.
> - **En datos (`Z4`):** Búfer local SQLite WAL de **72 horas** en el agente para cortes de Internet, hash SHA-256 por cada captura y bitácora encadenada inmutable. Económicamente, frente a licencias comerciales, el proyecto obtiene un **VAN positivo de `S/ 1,599.39`**, **TIR de `55.7 %`** y relación **Beneficio/Costo de `1.43`**.»

---

## Bloque 3 — Implementación en Vivo (10:00 – 20:00)

> **Preparación previa antes de empezar la exposición (2 min antes):**
> 1. Tener WireGuard activado en la laptop de Saúl (`10.50.20.13`) y en la de Alessandro (`10.50.99.10` o Keyla `10.50.20.15`).
> 2. Tener abierto el navegador en **`https://10.50.10.1`** autenticado como `supervisor`, y una ventana de incógnito lista para probar el rol `admin`.
> 3. Tener abierto Telegram en el celular/PC con el chat de **`@Monitor_Rust_SOll_bot`**.

### Paso 1 — Verificación del Perímetro Seguro y VPN en el VPS (10:00 – 12:00 · Saúl Alvarado)
1. Mostrar terminal SSH conectada al VPS (`10.50.10.1`) y ejecutar:
   ```bash
   sudo wg show
   cat /proc/sys/net/ipv4/ip_forward
   sudo docker ps --format "table {{.Names}}\t{{.Status}}"
   ```
2. **Qué destacar al jurado:** «Aquí vemos en vivo los túneles WireGuard de nuestros compañeros conectados desde distintos proveedores de Internet en Tacna, `ip_forward = 0` bloqueando tráfico lateral, y los 4 contenedores (`rustdesk-hbbs`, `rustdesk-hbbr`, `rustdesk-caddy-tls` y `rustdesk-audit-api`) corriendo sobre Debian 12.»

### Paso 2 — Conexión Remota RustDesk en Vivo y Correlación con Sysmon (12:00 – 15:00 · Saúl + Alessandro)
1. Alessandro (o Saúl) abre **RustDesk** (mostrando que apunta a `10.50.10.1` con la llave Ed25519) e inicia una conexión remota hacia la estación compañera.
2. En menos de 5 segundos:
   - La tarjeta en **`https://10.50.10.1`** cambia en vivo a color ámbar (**Sesión Remota Activa**).
   - Llega al instante la notificación push al bot de Telegram **`@Monitor_Rust_SOll_bot`** indicando el inicio de sesión y el **Peer ID**.
3. Dentro de la sesión remota, abrir una consola `cmd.exe` o crear un archivo de prueba `evidencia_upt.txt` y luego cerrar la sesión de RustDesk.
4. Pulsar el botón **Sesiones → Ver eventos →** en la tarjeta de esa estación:
   - Mostrar la duración exacta calculada, el **Peer ID** de quien se conectó, los cambios de ventana activa y los eventos **Sysmon EID 1 / EID 11** ocurridos exactamente dentro de ese intervalo ($t_{\text{inicio}} \le t_e \le t_{\text{fin}}$).

### Paso 3 — Captura Bajo Demanda con Ley N.° 31572 y Control RBAC (15:00 – 17:30 · Saúl Alvarado)
1. Como `supervisor`, pulsar **Captura** en una estación activa:
   - Mostrar que si se escribe menos de 10 caracteres, el sistema la rechaza.
   - Escribir: `Auditoria en vivo sustentacion final SO II` y enviar.
2. Mostrar cómo en la estación supervisada aparece la ventana emergente **«Aviso de supervisión - Captura de pantalla (Ley N° 31572)»** con el nombre del supervisor y el motivo.
3. Abrir **Galería** y mostrar la imagen recibida con su sello **`✓ SHA-256 íntegra`**.
4. Cambiar un instante a la ventana de incógnito autenticada como **`admin`**: intentar abrir **Galería** y mostrar que el backend bloquea el acceso (**Principio de menor privilegio RBAC**).

### Paso 4 — Integridad Criptográfica SHA-256, Telegram y Sitio Web Bootstrap (17:30 – 20:00 · Alessandro + Saúl)
1. En el Dashboard pulsar **Integridad SHA-256**: mostrar el banner verde **`✓ CADENA ÍNTEGRA`** verificando todos los bloques encadenados de `audit_log` y el botón de exportación **CSV / JSON**.
2. En Telegram enviar en vivo el comando `/estado` y `/sesiones` a **`@Monitor_Rust_SOll_bot`** y mostrar la respuesta instantánea (solo metadatos, cero imágenes).
3. Mostrar en 20 segundos el **Sitio Web oficial en GitHub Pages** construido con **Bootstrap 5.3** y la suite de **58/58 pruebas automatizadas**.

---

## Bloque 4 — Preguntas Frecuentes del Jurado (20:00 – 25:00)

1. **«¿Por qué usaron WireGuard y no abrieron directamente los puertos de RustDesk y FastAPI en el VPS?»**
   > Porque como demostraron **Aung et al. (2024)** con *HoneyWin*, exponer puertos de acceso remoto en Internet atrae millones de escaneos y fuerza bruta. Con WireGuard (`UDP 51820`), un escáner externo como `nmap` ni siquiera recibe respuesta si no posee la llave privada Curve25519 del equipo, reduciendo la superficie pública a un solo puerto silencioso.

2. **«¿Cómo evitan que una estación infectada ataque a las laptops de sus otros compañeros dentro de la VPN?»**
   > Mediante dos capas simultáneas: `net.ipv4.ip_forward = 0` en el kernel de Debian 12 y `policy drop` en la cadena `forward` de `nftables`, además de `AllowedIPs = 10.50.10.0/24` (*Split Tunneling*). Cada estación solo puede hablar con `10.50.10.1`, jamás con otra estación.

3. **«¿Qué pasa si un teletrabajador desconecta su Wi-Fi durante una sesión o cae el Internet?»**
   > Primero, el agente en Windows guarda cada latido cada 5 segundos en `offline_buffer.db` (SQLite en modo WAL con capacidad de 72 horas) y al volver la red vacía primero el búfer en estricto orden FIFO antes de enviar el dato actual (`0 %` de pérdida). Segundo, a los 60 segundos sin señal, el VPS marca la estación como **Sin señal**, cierra preventivamente la sesión con motivo `pérdida de señal` y alerta por Telegram.

4. **«¿Cómo garantizan que ni siquiera alguien con acceso a la base de datos modifique los registros de auditoría?»**
   > Implementamos una cadena criptográfica inspirada en **Lone y Mir (2019)**: cada fila de `audit_log` calcula `entry_hash = SHA-256(JSON[prev_hash, timestamp, actor, action, target, detail])`, y cada captura JPEG registra su propio `SHA-256`. Si se altera un solo carácter en la base de datos o un solo byte en una imagen en disco, el verificador `/api/v1/dashboard/audit/verify` detecta la ruptura e identifica exactamente el ID manipulado.
