# Manual de Usuario

**Proyecto:** Tracking and Analyzing Remote Desktop Connection Logs using RustDesk
**Curso:** Sistemas Operativos II — Universidad Privada de Tacna

Este manual explica cómo usar el sistema una vez desplegado (ver el *Manual de Despliegue*). Hay dos tipos de usuario:

| Perfil | Qué usa | Para qué |
| --- | --- | --- |
| **Supervisor** | Dashboard web (`http://<IP_DEBIAN>:8000`) | Ver el estado de cada estación, revisar la línea de tiempo y pedir capturas justificadas |
| **Trabajador / estudiante** | Su estación Windows con RustDesk y el agente | Trabajar con normalidad; recibe un aviso cuando se toma una captura de su pantalla |

> Este manual describe el **borrador de laboratorio** que está en el repositorio. Funciones como roles (RBAC), doble factor (TOTP), bitácora encadenada y filtros por fecha forman parte del diseño de la Unidad II y aún no están disponibles.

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

1. Abre `http://<IP_DEBIAN>:8000` en el navegador.
2. El navegador pide **usuario y contraseña**. Ingresa las credenciales que te entregó el administrador (definidas en `server/.env`).
3. Para cerrar sesión, cierra el navegador (la autenticación HTTP Basic se recuerda mientras el navegador esté abierto).

### 2.2. Panel principal

Cada estación conectada aparece como una tarjeta que se actualiza sola cada **3 segundos**:

| Elemento | Significado |
| --- | --- |
| **Identificador y nombre** | `client_id` de la estación y nombre del estudiante |
| Etiqueta **Sesión Remota Activa** (ámbar) / **Local** (gris) | Si el agente detecta una sesión de RustDesk abierta |
| **Ventana activa** | Título de la aplicación en primer plano |
| **Inactividad** | Segundos desde la última interacción física; en **rojo** cuando supera el umbral configurado |
| **CPU / RAM** | Carga del equipo en el último envío |

Si no hay estaciones, el panel muestra *"Esperando conexión de clientes Windows..."*.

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
- los segundos de inactividad (rojo si superan el umbral).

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
