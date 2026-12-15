# Arquitectura de la solución

**Proyecto:** Tracking and Analyzing Remote Desktop Connection Logs using RustDesk
**Fuente:** Informe de Proyecto N.º 02, secciones 5 y 6 ([PDF](../Informe_U2_Diseno_RustDesk.pdf)). Este documento resume los diagramas y el estado final desplegado en producción durante la Unidad III ([`server/`](../../server/), [`client/`](../../client/) y [`evidencias del piloto`](../../implementacion/evidencias/RESULTADOS_PILOTO_VPS.md)).

## 1. Decisiones de arquitectura

| Decisión | Opción elegida | Alternativa descartada y motivo |
| --- | --- | --- |
| Ubicación del servidor | VPS Debian 12 (DigitalOcean NYC3) | VM doméstica: la NAT del operador impide recibir conexiones |
| Acceso remoto seguro | WireGuard (UDP 51820) | Exponer puertos con TLS: amplía la superficie de ataque; OpenVPN: más complejo |
| Escritorio remoto | RustDesk Server OSS (`hbbs`/`hbbr`) | Server Pro: licencia; sus registros no incluyen procesos ni archivos |
| Base de datos | SQLite WAL (implementado) → PostgreSQL 16 (diseño) | Elastic: necesita más de 4 GiB de RAM |
| Lectura de Sysmon | API de eventos de Windows con `RecordId` | PowerShell periódico: pierde y duplica eventos |
| Correlación | Regla temporal `t_inicio ≤ t_e ≤ t_fin` | Aprendizaje profundo: requiere datos etiquetados |
| Proxy TLS | Caddy con CA interna, TLS 1.3 | Nginx: gestión manual de certificados |

## 2. Arquitectura lógica (cinco capas)

```mermaid
flowchart TB
  subgraph REC["1. Recolección (estación Windows 11)"]
    AG["Agente de telemetría<br/>inactividad · ventana activa · CPU/RAM"]
    SY["Sysmon<br/>EID 1 proceso · EID 11 archivo"]
    RD["Cliente RustDesk"]
    BUF[("Búfer offline<br/>SQLite WAL · 72 h · FIFO")]
    SY --> AG
    RD -. "registro de sesión" .-> AG
    AG <--> BUF
  end
  subgraph ACC["2. Acceso"]
    WG["Túnel WireGuard<br/>clave Curve25519 por equipo"]
    CAD["Caddy · TLS 1.3<br/>filtro por segmento"]
  end
  subgraph APP["3. Aplicación (Debian 12, Docker)"]
    API["API FastAPI<br/>ingesta · correlación · capturas · auth · auditoría"]
    HB["hbbs / hbbr<br/>señalización y relay"]
  end
  subgraph DAT["4. Datos"]
    DB[("Base de datos<br/>telemetría · sesiones · bitácora SHA-256")]
    FS[("Capturas JPEG<br/>+ hash SHA-256")]
  end
  subgraph PRE["5. Presentación"]
    DASH["Dashboard web<br/>RBAC + Argon2id"]
    TG["Alertas Telegram (opcional)"]
  end
  AG -- "HTTPS + Bearer token" --> WG --> CAD --> API
  RD -- "relay obligatorio" --> HB
  API --> DB
  API --> FS
  API --> DASH
  API -. "solo metadatos" .-> TG
```

## 3. Flujo de información

```mermaid
sequenceDiagram
  autonumber
  participant A as Agente (estación)
  participant API as API FastAPI
  participant DB as Base de datos
  participant S as Supervisor (dashboard)
  loop cada 5 s
    A->>API: POST /api/v1/telemetry (inactividad, ventana, Sysmon, sesión RustDesk)
    API->>DB: inserta, abre/cierra sesión y vincula session_id
    API-->>A: órdenes pendientes (¿captura? motivo, solicitante)
  end
  S->>API: POST /request-screenshot/{id} con motivo (≥ 10 caracteres)
  API->>DB: orden en cola + entrada en la bitácora encadenada
  A->>API: siguiente latido
  API-->>A: request_screenshot = true
  Note over A: Solo en horario 08:00–18:00<br/>y con aviso visible al trabajador
  A->>API: POST /api/v1/screenshot (JPEG)
  API->>DB: guarda archivo + SHA-256 + bitácora
  S->>API: GET /screenshots/{id}
  API-->>S: galería con motivo, solicitante e integridad
```

El servidor nunca abre conexiones hacia las estaciones: las órdenes viajan en la respuesta de cada latido. Si no hay red, el agente guarda los paquetes en el búfer y los reenvía en orden al volver la conexión.

## 4. Correlación de sesiones

Un evento `E` con marca `t_e` en la estación `h` pertenece a la sesión `S = ⟨h, t_inicio, t_fin⟩` si `t_inicio ≤ t_e ≤ t_fin`. En la implementación:

- La sesión se abre cuando el agente informa `is_remote_active = true` y se cierra al pasar a `false` o al detectarse **Sin señal** (60 s sin latidos).
- Cada fila de `telemetry_logs` recibe el `session_id` abierto en ese momento.
- `GET /api/v1/dashboard/sessions/{cliente}/{sesión}/events` devuelve solo los cambios de ventana, la inactividad y los eventos Sysmon de ese intervalo.

## 5. Modelo de datos (implementado)

```mermaid
erDiagram
  client_state ||--o{ telemetry_logs : "client_id"
  client_state ||--o{ remote_sessions : "client_id"
  remote_sessions ||--o{ telemetry_logs : "session_id"
  client_state ||--o{ screenshots : "client_id"
  client_state ||--o| pending_commands : "client_id"
  telemetry_logs {
    int id PK
    text client_id
    text timestamp_utc
    real idle_seconds
    text foreground_window
    int is_remote_active
    text sysmon_json
    int session_id FK
  }
  remote_sessions {
    int id PK
    text client_id
    text started_at
    text ended_at
    text end_reason
    real max_idle_seconds
    int sysmon_count
  }
  screenshots {
    int id PK
    text client_id
    text filename
    text reason
    text requested_by
    text sha256
  }
  pending_commands {
    text client_id PK
    int request_screenshot
    text reason
    text requested_by
  }
  client_state {
    text client_id PK
    text last_seen_server
    int open_session_id
    int offline_alerted
  }
  audit_log {
    int id PK
    text timestamp_utc
    text actor
    text action
    text detail
    text prev_hash
    text entry_hash
  }
```

`audit_log` es una cadena: `entry_hash = SHA-256(JSON[prev_hash, ts, actor, action, target, detail])`. Alterar, borrar o reordenar una fila rompe la cadena y la verificación indica el `id` exacto.

## 6. Estado frente al diseño

| Elemento del diseño U2 | Estado final en Unidad III (VPS en producción) |
| --- | --- |
| Agente con inactividad, ventana, Sysmon 1/11, búfer 72 h | ✅ Implementado, compilado a `.exe` y validado en 5 estaciones Windows 11 reales |
| Servicio SYSTEM + asistente de sesión separados | 🟡 Ejecutable único en sesión de usuario (con lectura de logs `LocalSystem` de RustDesk 1.5+) |
| Correlación por sesión y estado «Sin señal» | ✅ Implementado y validado con sesiones reales + Peer ID inferido |
| Capturas con motivo, aviso, horario y SHA-256 | ✅ Implementado (9 capturas reales verificadas con SHA-256 en el VPS) |
| Argon2id, RBAC de 3 roles y bloqueo tras 5 intentos | ✅ Implementado y cubierto por pruebas automatizadas |
| Segundo factor TOTP | ⏳ Proyectado como trabajo futuro |
| Bitácora encadenada SHA-256 | ✅ Implementado (28 bloques encadenados íntegros en producción) |
| Retención automática 30/90/365 días | ⏳ Política documentada; purga automática proyectada |
| WireGuard, Caddy TLS 1.3 (`default_sni`), nftables (`ip_forward=0`) | ✅ **Desplegado y activo en el VPS Debian 12** (`10.50.10.1:443`, `UDP 51820`) |
| Motor de base de datos | ✅ SQLite en modo WAL (`103.7 MiB` RAM total del stack; PostgreSQL 16 previsto para > 50 nodos) |
