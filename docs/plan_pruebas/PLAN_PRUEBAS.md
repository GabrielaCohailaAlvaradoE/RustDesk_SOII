# Plan de pruebas

**Fuente:** Informe de Proyecto N.º 02, sección 11 ([PDF](../../Informe_U2_Diseno_RustDesk.pdf)). Los resultados se registran en [`docs/evidencias/`](../evidencias/).

## 1. Estrategia

Cuatro niveles, primero en la máquina virtual de pruebas y luego en el piloto con cinco estaciones:

| Nivel | Qué cubre | Cómo |
| --- | --- | --- |
| Unitario e integración | API, autenticación, RBAC, bitácora, capturas, sesiones, búfer y detector del agente | [`tests/test_api.py`](../../server/tests/test_api.py): **57 pruebas automatizadas** ([última salida: 57/57](../evidencias/salida_pruebas_automatizadas.txt)) |
| Sistema | Agente + RustDesk + Sysmon + API en estaciones reales | Casos CP-01 a CP-10 |
| Seguridad | Exposición, autenticación, integridad | CP-11 a CP-13 y pruebas automatizadas |
| Aceptación | Utilidad y facilidad de uso percibidas | Encuesta TAM (8 participantes) |

Para repetir las pruebas automatizadas:

```bash
cd server
pip install -r requirements.txt httpx
pip install -r ../client/requirements.txt
python tests/test_api.py
```

## 2. Casos de prueba

**Automatizada** indica si una parte del caso ya la cubre `test_api.py`. Las columnas **Resultado** y **Fecha** las completa el equipo al ejecutar el piloto.

| ID | Qué se prueba (requerimiento) | Cómo se prueba | Criterio de aceptación | Automatizada | Resultado | Fecha |
| --- | --- | --- | --- | --- | --- | --- |
| CP-01 | Registro de estación (RF-01) | Alta de PC-01 | Primer latido visible en < 30 s | Parcial (aviso de estación nueva) | | |
| CP-02 | Detección de sesión (RF-02) | 20 sesiones RustDesk de duración conocida | 20/20; error de duración ≤ 10 s | Parcial (apertura, cierre y duración) | | |
| CP-03 | Inactividad (RF-03) | 5 min sin uso, cronometrado | Error ≤ 2 s | No (PoC: 590,0 / 590,0 s) | | |
| CP-04 | Sincronía horaria (RNF-08) | `chronyc tracking` y `w32tm /query /status` | Desfase < 1 s en 6 máquinas | No | | |
| CP-05 | Sysmon sin pérdida (RF-05) | 200 procesos y 200 archivos con script | ≥ 98 % y 0 duplicados | No | | |
| CP-06 | Búfer (RF-06, RNF-02) | Desconectar la VPN 30 min | 0 pérdidas; 0 duplicados | Sí (orden FIFO); PoC 9/9 | | |
| CP-07 | Correlación (RF-07) | Procesos dentro y fuera de una sesión | 100 % de asociaciones correctas | Sí | | |
| CP-08 | Estado (RF-08) | Apagar una estación | «Sin señal» en ≤ 70 s | Sí | | |
| CP-09 | Línea de tiempo y uso (RF-09, RNF-11) | Supervisor nuevo reconstruye una sesión | ≤ 5 min sin ayuda | No | | |
| CP-10 | Capturas y privacidad (RF-10, RNF-12, RF-13) | Pedir con y sin motivo, dentro y fuera de horario | 100 % según la regla | Parcial (motivo y orden de captura) | | |
| CP-11 | Autenticación (RF-11, RNF-04) | Ingresar con y sin TOTP; revisar el hash | 0 accesos sin segundo factor; Argon2id | Parcial (Argon2id, bloqueo y RBAC; TOTP pendiente) | | |
| CP-12 | Exposición (RNF-03) | `nmap -sU -sT` a la IP pública desde internet | 0 servicios además de 51820/UDP | No | | |
| CP-13 | Integridad (RF-12, RNF-05) | Alterar 10 filas de la bitácora en una copia | 10/10 detectadas | Sí (1 fila; repetir con 10) | | |
| CP-14 | Disponibilidad (RNF-01) | Latidos fallidos durante el piloto | ≥ 99,0 % en horario | No | | |
| CP-15 | Latencia (RNF-06) | Envío e inserción de 1 000 paquetes | p95 < 2 s | No (PoC local: p95 28,4 ms) | | |
| CP-16 | Consumo del agente (RNF-07) | Monitor de rendimiento 8 h | CPU < 1,5 %; < 35 MB | No (PoC: 0,047 %; 31,6 MB) | | |
| CP-17 | Escalabilidad (RNF-09) | Simulador de 50 estaciones | p95 < 2 s; 0 errores 5xx | No | | |
| CP-18 | Restauración (RNF-10) | Restaurar el respaldo en una VM vacía | ≤ 4 h; hashes coinciden | No | | |

## 3. Escenarios de cobertura (TCE)

Diez escenarios por estación (50 en total), de cuatro tipos:

| Tipo | Escenario | Eventos esperados |
| --- | --- | --- |
| A | Sesión de 30 min con actividad estándar | Inicio y fin de sesión, cambios de ventana |
| B | Sesión de 60 min con abandono del puesto | Inactividad ≥ 600 s y alerta |
| C | Procesos administrativos (`cmd.exe`, `powershell.exe`) | Sysmon EID 1 |
| D | Creación de archivos `.docx`, `.pdf`, `.zip` | Sysmon EID 11 |

**Tasa de captura de eventos:** TCE = eventos registrados en el dashboard / eventos ejecutados × 100. Criterio: **TCE ≥ 98 %**.

Plantilla de registro (una fila por escenario):

| Estación | N.º | Tipo | Inicio (hora) | Eventos ejecutados | Eventos en el dashboard | TCE % | Observaciones |
| --- | --- | --- | --- | --- | --- | --- | --- |
| PC-01 | 1 | A | | | | | |

## 4. Evaluación de aceptación (TAM)

Cuestionario Likert de 5 puntos: 4 ítems de utilidad percibida (PU) y 3 de facilidad de uso percibida (PEOU). Responden los 6 integrantes y 2 usuarios externos como supervisores, con consentimiento informado. Se acepta si la media de cada constructo es ≥ 4,0 y el alfa de Cronbach es ≥ 0,70. Con 8 participantes el resultado es descriptivo.

## 5. Matriz de trazabilidad

| Requerimiento | Componente | Caso |
| --- | --- | --- |
| RF-01 | API (autenticación, `client_state`) | CP-01 |
| RF-02 | Agente (detector RustDesk), hbbr | CP-02 |
| RF-03, RF-04 | Agente (inactividad, horario) | CP-03, CP-10 |
| RF-05 | Agente (Sysmon) | CP-05 |
| RF-06 | Búfer SQLite del agente | CP-06 |
| RF-07 | API (correlación) | CP-07 |
| RF-08, RF-09 | Dashboard | CP-08, CP-09 |
| RF-10 | Agente y API (capturas) | CP-10 |
| RF-11 | API (autenticación), Caddy | CP-11 |
| RF-12, RF-14 | API (auditoría, exportación) | CP-13 |
| RF-13 | Tarea de retención | CP-10, CP-18 |
| RNF-01, RNF-06 | VPS, API | CP-14, CP-15 |
| RNF-03, RNF-04 | WireGuard, firewall, Caddy | CP-11, CP-12 |
| RNF-07 | Agente | CP-16 |
| RNF-09 | VPS, API | CP-17 |
| RNF-10 | docker-compose, respaldos | CP-18 |
