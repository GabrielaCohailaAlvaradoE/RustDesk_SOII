# Manual de Usuario

**Proyecto:** Tracking and Analyzing Remote Desktop Connection Logs using RustDesk
**Curso:** Sistemas Operativos II — Universidad Privada de Tacna

Este manual explica cómo usar el sistema una vez desplegado (ver el *Manual de Despliegue*). Hay dos tipos de usuario:

| Perfil | Qué usa | Para qué |
| --- | --- | --- |
| **Supervisor** | Dashboard web | Ver estaciones, sesiones, bitácora SHA-256 y pedir/ver capturas justificadas |
| **Administrador (TI)** | Dashboard web | Supervisión operativa, prueba de Telegram y verificación de bitácora (**sin acceso a capturas**) |
| **Auditor** | Dashboard web | Solo lectura forense: sesiones, verificación de cadena SHA-256, galería y exportación CSV/JSON |
| **Trabajador / estudiante** | Su estación Windows con RustDesk y el agente | Trabajar con normalidad; recibe un aviso cuando se toma una captura de su pantalla |

> Las contraseñas se verifican con **Argon2id** y tras 5 intentos fallidos la cuenta se bloquea temporalmente (HTTP 429). Funciones previstas aún pendientes de migración: PostgreSQL y doble factor TOTP.

---

## 1. Qué registra el sistema (y qué no)

| Se registra | No se registra |
| --- | --- |
| Segundos sin usar teclado ni mouse (inactividad) | Teclas pulsadas o texto escrito |
| Título de la ventana en primer plano | Contenido de documentos, correos o chats |
| Porcentaje de uso de CPU y RAM | Cámara web ni micrófono |
| Si hay una sesión de RustDesk activa | Capturas automáticas (desactivadas por defecto) |
| Eventos de Sysmon: creación de procesos (EID 1) y de archivos (EID 11) | Capturas fuera del horario laboral configurado |
| Capturas de pantalla **solo cuando el supervisor las pide**, con motivo | |

---

## 2. Guía del supervisor (dashboard)

### 2.1. Ingresar

1. Activa tu túnel **WireGuard** en Windows e ingresa a `https://10.50.10.1` en el navegador (tras importar `caddy_root.crt`; en entorno de laboratorio local sin VPN se usa `http://<IP_DEBIAN>:8000`).
2. El navegador pide **usuario y contraseña**. Ingresa las credenciales de tu rol (`supervisor`, `admin` o `auditor`) entregadas por el administrador (verificadas con Argon2id en `server/.env`).
3. Para cerrar sesión, cierra el navegador (la autenticación HTTP Basic se mantiene solo durante la sesión del navegador).

### 2.2. Panel principal

Cada estación conectada aparece como una tarjeta que se actualiza sola cada **3 segundos**:

| Elemento | Significado |
| --- | --- |
| **Identificador y nombre** | `client_id` de la estación y nombre del estudiante |
| Etiqueta de estado | **En línea** (verde): reporta con normalidad · **Inactiva** (gris): sin teclado ni mouse más allá del umbral · **Sesión Remota Activa** (ámbar): hay una sesión de RustDesk abierta, con su hora de inicio · **Sin señal** (rojo): no reporta desde hace más de 60 s; se muestra la hora del último reporte y los datos quedan atenuados |
| **Ventana activa** | Título de la aplicación en primer plano |
| **Inactividad** | Segundos desde la última interacción física; en **rojo** cuando supera el umbral configurado |
| **CPU / RAM** | Carga del equipo en el último envío |

Si no hay estaciones, el panel muestra *"Esperando conexión de clientes Windows..."*.

En la cabecera, la etiqueta **Telegram: activo / desactivado** indica si las alertas por Telegram están configuradas. Si están activas, el botón **Probar Telegram** envía un mensaje de prueba al chat del supervisor.

### 2.3. Pedir una captura de pantalla

Las capturas solo se toman bajo demanda y con un motivo justificado (principio de proporcionalidad, Ley N° 31572).

1. En la tarjeta de la estación, pulsa **Captura**.
2. Escribe el **motivo** de la captura (mínimo 10 caracteres). Por ejemplo: *"Verificación de incidente reportado en el ticket 42"*.
3. Confirma. El sistema responde *"Orden de captura enviada..."*.
4. En el siguiente ciclo del agente (unos 5 segundos):
   - si la estación está **dentro del horario laboral**, se toma la captura y el trabajador ve un aviso en su pantalla con el motivo;
   - si está **fuera del horario**, el agente rechaza la orden y no se toma ninguna imagen.

Si cancelas o el motivo es demasiado corto, la orden no se envía.

### 2.4. Galería de capturas

Pulsa **Galería** para ver las últimas 20 capturas de la estación. Cada una muestra:
- la fecha y hora (UTC), el tipo (`demand` = bajo demanda) y el supervisor que la pidió;
- el **motivo** registrado;
- la ventana que estaba activa en ese momento.

### 2.5. Línea de tiempo forense

Pulsa **Timeline** para ver los últimos 50 registros de la estación, del más reciente al más antiguo. Cada fila indica:
- la hora (UTC) del registro;
- **SESIÓN REMOTA** (ámbar) o **ACTIVIDAD LOCAL**;
- la ventana activa;
- los segundos de inactividad (rojo si superan el umbral);
- el número de la sesión remota a la que pertenece el registro (`#12`), si lo hay.

### 2.6. Sesiones remotas

Pulsa **Sesiones** para ver las sesiones de RustDesk de la estación (las 20 más recientes). El sistema abre una sesión cuando el agente detecta una conexión remota y la cierra cuando termina. Cada sesión muestra:
- inicio, fin (o **en curso**) y duración;
- cuántos registros y eventos de Sysmon ocurrieron durante ella;
- la inactividad máxima registrada (en rojo si pasó de un minuto);
- la marca **cerrada por pérdida de señal** si la estación dejó de reportar con la sesión abierta.

Pulsa **Ver eventos** para reconstruir lo ocurrido **dentro de esa sesión**: los cambios de ventana, los periodos de inactividad y los eventos de Sysmon, en orden cronológico. Usa **← Volver a las sesiones** para regresar a la lista.

### 2.7. Alertas y comandos de Telegram

Si el administrador configuró el bot (ver *Manual de Despliegue*, sección 3.5), el chat del supervisor recibe avisos cuando una estación:
- se conecta por primera vez o vuelve a reportar después de quedar sin señal;
- **inicia** o **termina** una sesión remota (con su duración);
- queda **sin señal**;
- pasa más de 10 minutos sin teclado ni mouse durante una sesión remota;
- recibe una **orden de captura** (con el supervisor y el motivo).

Comandos disponibles en el chat: `/estado` (estado actual de cada estación), `/sesiones` (últimas 10 sesiones) y `/ayuda`.

Por privacidad, Telegram solo recibe estos metadatos: nunca capturas ni títulos de ventana. Las capturas se piden únicamente desde el dashboard.

### 2.8. Integridad forense (Bitácora encadenada SHA-256) y exportación

Pulsa **Integridad SHA-256** en la cabecera del dashboard para abrir el panel de auditoría:
- **Verificar cadena:** recorre criptográficamente todos los registros de `audit_log` (inicios/cierres de sesión, pérdidas de señal, solicitudes y subidas de capturas, bloqueos por fuerza bruta) y muestra **CADENA ÍNTEGRA** en verde o alerta en rojo con el ID exacto si alguna fila fue alterada en la base de datos.
- **Integridad de capturas:** cada imagen en **Galería** muestra su huella SHA-256 y comprueba contra el archivo en disco si está íntegra o fue modificada.
- **Exportar CSV / Sesiones CSV:** descarga la bitácora encadenada o las sesiones remotas en CSV (también disponible en JSON vía `/api/v1/dashboard/export/{sessions|audit}?format=json`).

Para cerrar una ventana emergente, pulsa **× Cerrar**.

---

## 3. Guía del trabajador / estudiante (estación Windows)

### 3.1. Uso diario

- El agente se inicia solo al iniciar sesión (si el administrador configuró el arranque automático) y trabaja en segundo plano, sin ventanas.
- No necesitas hacer nada: trabaja con normalidad y conéctate por RustDesk cuando sea necesario.

### 3.2. Aviso de captura de pantalla

Cuando el supervisor toma una captura, aparece una ventana **"Aviso de supervisión - Captura de pantalla"** que indica:
- quién pidió la captura,
- el motivo,
- la hora.

El aviso aparece **después** de tomar la imagen, así que no sale en la captura. Pulsa **Aceptar** para cerrarlo.

### 3.3. Horario y desconexión digital

Fuera del horario configurado (por defecto, de 08:00 a 18:00) el agente **rechaza cualquier captura de pantalla**. La telemetría básica (inactividad, CPU/RAM, estado de RustDesk) sigue enviándose.

### 3.4. Sin conexión a internet

Si el servidor no responde, el agente guarda los registros en un búfer local (`offline_buffer.db`) y los reenvía automáticamente cuando vuelve la conexión. No se pierde información.

### 3.5. Dónde ver lo que hace el agente

En la carpeta del agente, el archivo `agent_activity.log` registra cada envío, las capturas tomadas o rechazadas y los errores de conexión.

---

## 4. Preguntas frecuentes

**¿El sistema registra lo que escribo?**
No. Solo mide *cuánto tiempo* pasó desde la última interacción con el teclado o el mouse (función `GetLastInputInfo` de Windows), sin registrar qué teclas se pulsaron.

**¿Me pueden tomar capturas sin que lo sepa?**
Con la configuración por defecto, no: las capturas automáticas están desactivadas, cada captura requiere un motivo y aparece un aviso en tu pantalla. Fuera del horario laboral no se toman capturas.

**¿Quién puede ver el dashboard?**
Solo quien tenga el usuario y la contraseña del supervisor.

**¿Qué pasa si apago la computadora?**
El agente se detiene. La tarjeta muestra los últimos datos recibidos hasta que la estación vuelva a conectarse.
