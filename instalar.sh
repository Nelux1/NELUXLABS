#!/usr/bin/env bash
# Instala y prende NELUXLABS en Kali, Debian o Ubuntu. Se puede ejecutar todas las veces que haga falta.
set -euo pipefail
cd "$(dirname "$0")"
NOMBRE=neluxlabs.test
paso() { printf '\n\033[1;32m[NELUXLABS]\033[0m %s\n' "$1"; }
fallo() { printf '\n\033[1;31m[NELUXLABS]\033[0m %s\n' "$1" >&2; exit 1; }

SUDO=sudo
if [ "$(id -u)" -eq 0 ]; then SUDO=""; fi

if ! command -v docker >/dev/null || ! { $SUDO docker compose version || command -v docker-compose; } >/dev/null 2>&1; then
  command -v apt-get >/dev/null || fallo "Instalá Docker y Docker Compose, y volvé a ejecutar este script."
  paso "Instalando Docker (te puede pedir tu contraseña)"
  $SUDO apt-get update
  if command -v docker >/dev/null; then $SUDO apt-get install -y docker-compose; else $SUDO apt-get install -y docker.io docker-compose; fi
fi

if ! $SUDO docker info >/dev/null 2>&1; then
  paso "Prendiendo Docker"
  # Docker espera a network-online.target. Con NetworkManager y systemd-networkd prendidos a la vez,
  # systemd-networkd-wait-online no recibe nunca "conectado" y Docker arranca recién cuando vence (unos 2 min).
  if systemctl is-enabled --quiet systemd-networkd-wait-online.service 2>/dev/null \
     && systemctl is-active --quiet NetworkManager 2>/dev/null; then
    echo "  Puede tardar hasta 2 minutos sin mostrar nada: no está colgado, esperá."
    echo "  Para que arranque al instante la próxima vez (tu red la sigue manejando NetworkManager):"
    echo "    sudo systemctl disable --now systemd-networkd-wait-online.service systemd-networkd.service systemd-networkd.socket"
  else
    echo "  Puede tardar un poco la primera vez."
  fi
  $SUDO systemctl start docker || fallo "No se pudo prender Docker. Probá con: sudo systemctl status docker"
fi

if ! grep -qE "^[^#]*[[:space:]]$NOMBRE([[:space:]]|\$)" /etc/hosts; then
  paso "Agregando $NOMBRE a /etc/hosts, para poder usar Burp o ZAP"
  printf '\n127.0.0.1 %s\n' "$NOMBRE" | $SUDO tee -a /etc/hosts >/dev/null
fi

if $SUDO docker compose version >/dev/null 2>&1; then COMPOSE="$SUDO docker compose"; else COMPOSE="$SUDO docker-compose"; fi

if [ -z "$($COMPOSE ps -q 2>/dev/null)" ] && (exec 3<>/dev/tcp/127.0.0.1/8000) 2>/dev/null; then
  fallo "El puerto 8000 está ocupado por otro programa. Cerralo y volvé a ejecutar este script."
fi

paso "Armando y prendiendo los laboratorios (la primera vez tarda)"
$COMPOSE up -d --build

for _ in $(seq 1 30); do
  if python3 -c "import urllib.request as u; u.build_opener(u.ProxyHandler({})).open('http://127.0.0.1:8000/', timeout=2)" 2>/dev/null; then
    cat <<FIN

============================================================
  NELUXLABS está listo
============================================================

  ENTRAR
    1. Abrí Firefox
    2. Entrá a   http://$NOMBRE:8000
    3. Escribí tu nombre y apellido, y elegí un laboratorio

  USARLO CON BURP O ZAP
    1. Abrí Burp o ZAP (escuchan en el puerto 8080)
    2. En Burp, dejá apagado Proxy > Intercept
    3. En FoxyProxy, elegí el perfil de Burp o ZAP
    4. Entrá a la misma dirección: http://$NOMBRE:8000
    5. Tus pedidos aparecen en Proxy > HTTP history

    No uses "localhost": Firefox no lo manda por el proxy.

  APAGAR              $COMPOSE down
  VOLVER A PRENDER    ./instalar.sh
============================================================
FIN
    exit 0
  fi
  sleep 1
done
fallo "Se prendió, pero no responde. Mirá el error con: $COMPOSE logs"
