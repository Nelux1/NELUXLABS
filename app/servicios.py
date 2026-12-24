"""Servicios de red para el laboratorio 8-1: un FTP con acceso anónimo y un SSH falso que solo muestra su versión.

Corre en un contenedor aparte y publica sus puertos solo en 127.0.0.1. No tiene datos del portal.
"""
import os, socket, tempfile, threading
from pyftpdlib.authorizers import DummyAuthorizer
from pyftpdlib.handlers import FTPHandler
from pyftpdlib.servers import FTPServer

CODIGO = "DELTA-7731-SURCO"


def ssh_falso(puerto):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", puerto))
    s.listen(20)
    while True:
        c, _ = s.accept()
        try:
            c.settimeout(3)
            c.sendall(b"SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.8\r\n")
            c.recv(256)
        except OSError:
            pass
        finally:
            c.close()


def main():
    raiz = tempfile.mkdtemp(prefix="ftp-")
    os.makedirs(os.path.join(raiz, "respaldos"))
    with open(os.path.join(raiz, "LEEME.txt"), "w") as f:
        f.write("Servidor de archivos de Agroinsumos Delta.\nLos respaldos del panel están en la carpeta respaldos.\n")
    with open(os.path.join(raiz, "respaldos", "panel-config.txt"), "w") as f:
        f.write(f"# Configuración del panel de pedidos\nusuario=deposito\ncodigo_de_acceso={CODIGO}\n")
    a = DummyAuthorizer()
    a.add_anonymous(raiz)  # VULNERABLE: cualquiera entra sin usuario y lee todo
    h = FTPHandler
    h.authorizer = a
    h.banner = "(vsFTPd 3.0.3)"
    desde, hasta = map(int, os.environ.get("FTP_PASIVOS", "30000-30009").split("-"))
    h.passive_ports = range(desde, hasta + 1)
    h.masquerade_address = "127.0.0.1"
    threading.Thread(target=ssh_falso, args=(int(os.environ.get("SSH_PUERTO", "2122")),), daemon=True).start()
    FTPServer(("0.0.0.0", int(os.environ.get("FTP_PUERTO", "2121"))), h).serve_forever()


if __name__ == "__main__":
    main()
