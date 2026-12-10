#!/bin/bash
# ==============================================================================
# Script de Despliegue Automatizado para Linux Debian 12
# «Tracking and Analyzing Remote Desktop Connection Logs using RustDesk»
# Universidad Privada de Tacna - Sistemas Operativos II
# ==============================================================================

set -e

echo "=== 1. Actualizando paquetes del sistema ==="
sudo apt-get update && sudo apt-get upgrade -y

echo "=== 2. Instalando dependencias básicas y Docker ==="
sudo apt-get install -y curl wget git ufw ca-certificates gnupg lsb-release

if ! command -v docker &> /dev/null; then
    echo "Instalando Docker Engine..."
    sudo mkdir -p /etc/apt/keyrings
    curl -fsSL https://download.docker.com/linux/debian/gpg | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/debian $(lsb_release -cs) stable" | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
    sudo apt-get update
    sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
fi

echo "=== 3. Configurando Firewall (UFW) para RustDesk y API ==="
sudo ufw allow 21115:21119/tcp
sudo ufw allow 21116/udp
sudo ufw allow 8000/tcp
sudo ufw allow 22/tcp
sudo ufw --force enable

echo "=== 4. Creando carpetas de almacenamiento ==="
mkdir -p data db_data screenshots

echo "=== 5. Generando credenciales del Dashboard y Token API (server/.env) ==="
if [ ! -f .env ]; then
    DASH_PASS=$(head -c 18 /dev/urandom | base64 | tr -d '/+=')
    ADMIN_PASS=$(head -c 18 /dev/urandom | base64 | tr -d '/+=')
    AUDITOR_PASS=$(head -c 18 /dev/urandom | base64 | tr -d '/+=')
    GEN_API_TOKEN=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')
    {
        echo "DASHBOARD_USER=supervisor"
        echo "DASHBOARD_PASSWORD=${DASH_PASS}"
        echo "ADMIN_USER=admin"
        echo "ADMIN_PASSWORD=${ADMIN_PASS}"
        echo "AUDITOR_USER=auditor"
        echo "AUDITOR_PASSWORD=${AUDITOR_PASS}"
        echo "API_TOKEN=${GEN_API_TOKEN}"
    } > .env
    chmod 600 .env
    echo "Archivo .env creado con contraseñas RBAC y API_TOKEN aleatorios."
else
    echo "Se reutiliza el archivo .env existente."
fi

echo "=== 6. Levantando contenedores (RustDesk hbbs/hbbr + API Dashboard) ==="
sudo docker compose up -d --build

echo ""
echo "=============================================================================="
echo "¡Despliegue exitoso en Debian 12!"
echo "Dashboard de Supervisión activo en: http://$(hostname -I | awk '{print $1}'):8000"
echo "Usuario y contraseña del Dashboard: cat ./.env"
echo "Para ver la llave pública de RustDesk para los clientes ejecuta:"
echo "cat ./data/id_ed25519.pub"
echo "=============================================================================="
