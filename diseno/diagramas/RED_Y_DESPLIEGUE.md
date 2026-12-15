# Diagramas de red y de despliegue

**Fuente:** Informe de Proyecto N.º 02, secciones 5.3, 6 y 7 ([PDF](../Informe_U2_Diseno_RustDesk.pdf)). Las configuraciones aplicadas en el VPS real están en [`server/infra/`](../../server/infra/), [`implementacion/configuraciones/`](../../implementacion/configuraciones/) y [`docker-compose.secure.yml`](../../server/docker-compose.secure.yml).

## 1. Topología de red (estrella sobre WireGuard)

```mermaid
flowchart LR
  subgraph INTERNET["Internet"]
    direction TB
    subgraph H1["Hogar 1 (NAT)"]
      PC1["PC-01<br/>10.50.20.11"]
    end
    subgraph H2["Hogar 2 (NAT)"]
      PC2["PC-02<br/>10.50.20.12"]
    end
    subgraph H3["Hogares 3–5 (NAT)"]
      PC3["PC-03 … PC-05<br/>10.50.20.13–15"]
    end
    subgraph HA["Puesto de administración"]
      ADM["PC-ADM<br/>10.50.99.10"]
    end
  end
  subgraph VPS["VPS Debian 12 · IP pública (doc.) 203.0.113.10"]
    FW["Cloud Firewall + nftables<br/>solo UDP 51820 en eth0"]
    WG0["wg0 · 10.50.10.1"]
    FW --> WG0
  end
  PC1 -- "túnel WireGuard<br/>keepalive 25 s" --> FW
  PC2 -- "túnel WireGuard" --> FW
  PC3 -- "túnel WireGuard" --> FW
  ADM -- "túnel WireGuard" --> FW
```

El túnel es **dividido**: solo el tráfico hacia `10.50.10.0/24` entra a la VPN. Las estaciones salen por la NAT de su casa sin abrir puertos. El reenvío IP del servidor está desactivado (`net.ipv4.ip_forward = 0`), así que una estación no puede alcanzar a otra.

## 2. Segmentación en capa 3

| Segmento | Subred | Miembros | Puede acceder a | VLAN equivalente (referencial) |
| --- | --- | --- | --- | --- |
| Servicios | 10.50.10.0/24 | Servidor `10.50.10.1` | — | VLAN 10 |
| Estaciones | 10.50.20.0/24 | PC-01 a PC-05 (`.11`–`.15`) | `10.50.10.1`: 443 y 21115–21117 | VLAN 20 |
| Administración | 10.50.99.0/24 | PC-ADM `10.50.99.10` | `10.50.10.1`: 22, 443 y 21115–21117 | VLAN 99 |

No se usan VLAN 802.1Q porque cada estación está en una red doméstica distinta, sin un switch común.

## 3. Plan de direccionamiento

| Red / host | Dirección | Uso |
| --- | --- | --- |
| Segmento servicios | 10.50.10.0/24 | `wg0` del servidor: 10.50.10.1 |
| Segmento estaciones | 10.50.20.0/24 | PC-01 a PC-05: 10.50.20.11–15 (/32) |
| Segmento administración | 10.50.99.0/24 | PC-ADM: 10.50.99.10 (/32) |
| Red Docker frontend | 172.20.10.0/24 | Caddy .2, API .3 |
| Red Docker backend (interna) | 172.20.20.0/24 | API .3, base de datos .4 |
| Pruebas (VirtualBox solo anfitrión) | 192.168.56.0/24 | Anfitrión .1, VM .10 |

## 4. Reglas de firewall

| ID | Capa | Origen | Destino / puerto | Acción |
| --- | --- | --- | --- | --- |
| F01 | Cloud Firewall | 0.0.0.0/0 | 51820/UDP | Permitir |
| F02 | Cloud Firewall | 0.0.0.0/0 | Cualquier otro | Descartar |
| F03 | nftables `eth0` | Cualquiera | 51820/UDP | Permitir |
| F04 | nftables `eth0` | Cualquiera | Resto | Descartar y registrar (5/min) |
| F05 | nftables `wg0` | 10.50.99.0/24 | 22/TCP | Permitir |
| F06 | nftables `wg0` | 10.50.20.0/24, 10.50.99.0/24 | 21115–21117/TCP, 21116/UDP | Permitir |
| F07 | nftables `wg0` | 10.50.20.0/24, 10.50.99.0/24 | 443/TCP | Permitir |
| F08 | nftables forward | 10.50.0.0/16 | 10.50.0.0/16 | Descartar |
| F09 | nftables output | Servidor | 80, 443/TCP; 53, 123/UDP | Permitir (actualizaciones, DNS, NTP) |
| F10 | Caddy (capa 7) | 10.50.20.0/24 | `/api/v1/telemetry`, `/api/v1/screenshot` | Permitir; resto 403 |
| F11 | Caddy (capa 7) | 10.50.99.0/24 | Dashboard y `/api/v1/dashboard/*` | Permitir |

**Estado en producción (Unidad III):** F01–F09 están **activas en el VPS Debian 12** mediante [`nftables.conf`](../../server/infra/nftables.conf) y `net.ipv4.ip_forward = 0`, con Caddy sirviendo **TLS 1.3** (`default_sni 10.50.10.1`) exclusivamente sobre `wg0` (`10.50.10.1:443`). Las reglas F10 y F11 (filtro adicional de rutas L7 por subred en Caddy) se suplen hoy mediante autenticación diferenciada Bearer Token vs. Argon2id + RBAC.

## 5. Diagrama de despliegue

```mermaid
flowchart TB
  subgraph WIN["Estación Windows 11 (×5)"]
    RDC["RustDesk cliente"]
    SYS["Sysmon"]
    AGT["agent.py / agente .exe<br/>+ offline_buffer.db"]
    WGC["WireGuard cliente"]
  end
  subgraph SRV["VPS Debian 12 (2 vCPU · 2–4 GiB)"]
    NFT["nftables · ip_forward = 0"]
    WGS["WireGuard wg0 10.50.10.1"]
    subgraph DOCKER["Docker Compose"]
      HBBS["hbbs<br/>21115–21116"]
      HBBR["hbbr<br/>21117"]
      CADDY["Caddy<br/>10.50.10.1:443"]
      API["API FastAPI<br/>127.0.0.1:8000"]
      VOL[("Volúmenes:<br/>data/ · screenshots/ · db")]
    end
  end
  WGC == "UDP 51820" ==> NFT --> WGS
  WGS --> CADDY --> API --> VOL
  WGS --> HBBS
  WGS --> HBBR
  AGT --> WGC
  RDC --> WGC
```

| Entorno | Archivo | Uso |
| --- | --- | --- |
| Laboratorio aislado | [`docker-compose.yml`](../../server/docker-compose.yml) | API HTTP en 8000 y RustDesk en la red local de prueba |
| Producción / VPS | [`docker-compose.secure.yml`](../../server/docker-compose.secure.yml) + [`Caddyfile`](../../server/Caddyfile) | API en `127.0.0.1`, Caddy TLS 1.3 solo en `10.50.10.1` |
| Endurecimiento del host | [`setup_vpn_hardening.sh`](../../server/infra/setup_vpn_hardening.sh), [`nftables.conf`](../../server/infra/nftables.conf), [`wg0.conf.example`](../../server/infra/wg0.conf.example) | WireGuard, firewall y `ip_forward = 0` |
