#!/bin/bash
# ==============================================================================
# Endurecimiento de Red en Debian 12: WireGuard + nftables + ip_forward = 0
# Arquitectura objetivo de Unidad II / Unidad III (UPT - SO II)
#
# ORDEN OBLIGATORIO:
#   1. Configurar /etc/wireguard/wg0.conf y levantar wg-quick@wg0.
#   2. Comprobar que se puede entrar por SSH a través de la VPN (ssh usuario@10.50.10.1)
#      desde el segmento de administración (10.50.99.0/24).
#   3. Recién entonces ejecutar este script: deja UDP 51820 como único puerto público,
#      por lo que el SSH por la IP pública deja de funcionar.
# ==============================================================================

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "=== 1. Instalando WireGuard y nftables ==="
sudo apt-get update
sudo apt-get install -y wireguard nftables

echo "=== 2. Comprobando que la VPN WireGuard está activa ==="
if ! ip link show wg0 >/dev/null 2>&1; then
    echo "ERROR: la interfaz wg0 no existe."
    echo "Configure /etc/wireguard/wg0.conf (base: ${SCRIPT_DIR}/wg0.conf.example) y ejecute:"
    echo "  sudo chmod 600 /etc/wireguard/wg0.conf && sudo systemctl enable --now wg-quick@wg0"
    echo "Luego verifique el acceso SSH por la VPN y vuelva a ejecutar este script."
    echo "No se aplicó el firewall para no bloquear su sesión SSH actual."
    exit 1
fi
if [ "${CONFIRM_VPN_SSH:-}" != "si" ]; then
    read -r -p "¿Ya comprobó que puede entrar por SSH a través de la VPN (10.50.10.1)? Escriba 'si' para continuar: " ans
    if [ "$ans" != "si" ]; then
        echo "Cancelado. No se modificó el firewall."
        exit 1
    fi
fi

echo "=== 3. Desactivando reenvío IP en kernel (mitigación de movimiento lateral) ==="
sudo tee /etc/sysctl.d/99-rustdesk-isolation.conf > /dev/null <<'EOF'
net.ipv4.ip_forward = 0
net.ipv6.conf.all.forwarding = 0
EOF
sudo sysctl --system

# Docker vuelve a activar ip_forward al arrancar salvo que se le indique lo contrario.
# El stack seguro usa la red del host (docker-compose.secure.yml), así que no lo necesita.
if [ -f /etc/docker/daemon.json ]; then
    if ! grep -q '"ip-forward"' /etc/docker/daemon.json; then
        echo "AVISO: /etc/docker/daemon.json ya existe. Agregue manualmente: \"ip-forward\": false"
    fi
else
    sudo mkdir -p /etc/docker
    echo '{ "ip-forward": false }' | sudo tee /etc/docker/daemon.json > /dev/null
fi

echo "=== 4. Aplicando política nftables (único puerto público: UDP 51820) ==="
# UFW (usado por deploy_debian.sh en modo laboratorio) se reemplaza por nftables.
if command -v ufw >/dev/null 2>&1; then
    sudo ufw --force disable || true
fi
sudo cp "${SCRIPT_DIR}/nftables.conf" /etc/nftables.conf
sudo systemctl enable --now nftables
sudo nft -f /etc/nftables.conf

# "flush ruleset" borra también las reglas de Docker: se reinicia para que las regenere.
if systemctl is-active --quiet docker; then
    sudo systemctl restart docker
fi

echo ""
echo "Listo. Siguiente paso:"
echo "  cd $(dirname "${SCRIPT_DIR}") && sudo docker compose -f docker-compose.secure.yml up -d --build"
