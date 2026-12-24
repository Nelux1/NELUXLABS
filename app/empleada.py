"""Laboratorio 12-1: una empleada que entra a la intranet del depósito por HTTP, sin cifrar, cada 20 segundos.

Corre en su propio contenedor, conectada solo a la red "oficina". Desde tu equipo esa red es la interfaz
nl-oficina, y ahí Wireshark ve pasar el usuario y la clave en texto plano.
"""
import os, time, urllib.error, urllib.parse, urllib.request

DESTINO = os.environ.get("DESTINO", "http://neluxlabs:8000")
USUARIO, CLAVE = "lvega", "Deposito.Andes-26"
CABECERAS = {"Host": "neluxlabs.test", "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Intranet-Andes/3.1"}


def pedir(ruta, datos=None, extra=None):
    cuerpo = urllib.parse.urlencode(datos).encode() if datos else None
    r = urllib.request.Request(DESTINO + ruta, data=cuerpo, headers={**CABECERAS, **(extra or {})})
    try:
        with urllib.request.urlopen(r, timeout=10) as x:
            x.read()
    except (urllib.error.URLError, OSError):
        pass


def main():
    while True:
        pedir("/lab/12-1/")
        pedir("/lab/12-1/ingresar", {"usuario": USUARIO, "clave": CLAVE}, {"Content-Type": "application/x-www-form-urlencoded", "Referer": "http://neluxlabs.test/lab/12-1/"})
        time.sleep(int(os.environ.get("CADA", "20")))


if __name__ == "__main__":
    main()
