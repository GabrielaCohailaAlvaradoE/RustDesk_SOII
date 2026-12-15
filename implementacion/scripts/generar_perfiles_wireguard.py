#!/usr/bin/env python3
"""
Generador reproducible de llaves Curve25519 y perfiles WireGuard (Zona Z2).
Produce:
  - wg0.conf para el VPS Debian 12 (10.50.10.1/16, UDP 51820)
  - Un archivo .conf individual por cada estación Windows (Split Tunneling:
    AllowedIPs = 10.50.10.0/24 y PersistentKeepalive = 25 para NAT Traversal).

Uso:
  python generar_perfiles_wireguard.py --endpoint <IP_PUBLICA_VPS>:51820 --out ./salida_wg
"""

import argparse
import base64
import os
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519

PEERS = [
    ("CLIENT_01_COHAILA",  "10.50.20.11", "Cohaila Alvarado, Gabriela Estefania"),
    ("CLIENT_02_CALDERON", "10.50.20.12", "Calderon Rodriguez, Juan Carlos"),
    ("CLIENT_03_ALVARADO", "10.50.20.13", "Alvarado Urbano, Saul Jose"),
    ("CLIENT_04_ESTEBAN",  "10.50.20.14", "Esteban Ramos, Ana Cecilia"),
    ("CLIENT_05_LOPEZ",    "10.50.20.15", "Lopez Ojeda, Keyla Noelia"),
    ("CLIENT_06_LANCHIPA", "10.50.99.10", "Lanchipa Salinas, Alessandro Giuseppe"),
]


def gen_wg_keypair() -> tuple[str, str]:
    priv = x25519.X25519PrivateKey.generate()
    priv_b64 = base64.b64encode(
        priv.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
    ).decode("ascii")
    pub_b64 = base64.b64encode(
        priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    ).decode("ascii")
    return priv_b64, pub_b64


def main() -> None:
    parser = argparse.ArgumentParser(description="Genera wg0.conf y perfiles cliente WireGuard.")
    parser.add_argument("--endpoint", required=True, help="IP_PUBLICA_VPS:51820")
    parser.add_argument("--server-ip", default="10.50.10.1", help="IP VPN del VPS (default: 10.50.10.1)")
    parser.add_argument("--out", default="./wg_generados", help="Directorio de salida (no versionar)")
    args = parser.parse_args()

    os.makedirs(args.out, exist_ok=True)
    srv_priv, srv_pub = gen_wg_keypair()

    wg0_lines = [
        "# /etc/wireguard/wg0.conf — Generado automáticamente (chmod 600)",
        "[Interface]",
        f"Address = {args.server_ip}/16",
        "ListenPort = 51820",
        f"PrivateKey = {srv_priv}",
        "",
    ]

    for code, ip_addr, label in PEERS:
        cli_priv, cli_pub = gen_wg_keypair()
        wg0_lines.extend([
            f"# {code} — {label}",
            "[Peer]",
            f"PublicKey = {cli_pub}",
            f"AllowedIPs = {ip_addr}/32",
            "",
        ])

        client_conf = "\n".join([
            f"# Perfil WireGuard — {code} ({label})",
            "[Interface]",
            f"PrivateKey = {cli_priv}",
            f"Address = {ip_addr}/32",
            "",
            "[Peer]",
            f"PublicKey = {srv_pub}",
            f"Endpoint = {args.endpoint}",
            "AllowedIPs = 10.50.10.0/24",
            "PersistentKeepalive = 25",
            "",
        ])
        with open(os.path.join(args.out, f"{code}.conf"), "w", encoding="utf-8") as cf:
            cf.write(client_conf)

    wg0_path = os.path.join(args.out, "wg0.conf")
    with open(wg0_path, "w", encoding="utf-8") as sf:
        sf.write("\n".join(wg0_lines))
    try:
        os.chmod(wg0_path, 0o600)
    except OSError:
        pass

    print(f"Perfiles generados en: {os.path.abspath(args.out)}")
    print(f"Clave pública del VPS: {srv_pub}")


if __name__ == "__main__":
    main()
