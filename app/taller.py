"""Taller: ejecuta de verdad lo que mandan los laboratorios de RCE, comandos, plantillas y LFI a RCE.

Corre en un contenedor aparte, sin salida a internet, sin puertos abiertos y sin los datos del portal.
No lo ejecutes fuera de Docker: corre código escrito por el alumno.
"""
import json, os, shutil, signal, subprocess, sys, tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CONSULTA = '''consulta() {
  if [ -z "$1" ]; then echo "consulta: falta el equipo"; return 1; fi
  echo "Consultando $1 ..."; echo "$1 responde. Tiempo: 12 ms"
}
consulta '''
CALCULO = "import sys\ntry:\n    print(eval(sys.stdin.read()))\nexcept Exception as e:\n    print(type(e).__name__ + ': ' + str(e))"
TARJETA = '''import sys, json
from jinja2 import Environment
d = json.load(sys.stdin)
try:
    print(Environment().from_string(d["texto"]).render(tienda={"nombre": "Florería Azahar", "ciudad": "Córdoba", "clave_interna": d["flag"]}))
except Exception as e:
    print(type(e).__name__ + ": " + str(e))'''


def ejecutar(tipo, entrada, flag):
    d = tempfile.mkdtemp(prefix="lab-")
    try:
        if tipo == "tarjeta":
            cmd, dato = [sys.executable, "-c", TARJETA], json.dumps({"texto": entrada, "flag": flag})
        else:
            with open(os.path.join(d, "flag.txt"), "w") as f:
                f.write(flag + "\n")
            if tipo == "consulta":
                cmd, dato = ["sh", "-c", CONSULTA + entrada], ""
            elif tipo == "comando":  # 23-1: el comando que quedó escrito en el log y se incluyó
                cmd, dato = ["sh", "-c", entrada], ""
            else:
                cmd, dato = [sys.executable, "-c", CALCULO], entrada
        p = subprocess.Popen(cmd, cwd=d, env={"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": d}, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            out = p.communicate(dato.encode(), timeout=8)[0]
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            out = p.communicate()[0] + b"\n(cortado a los 8 segundos)"
        return out[:6000].decode("utf-8", "replace")
    finally:
        shutil.rmtree(d, ignore_errors=True)


class Pedido(BaseHTTPRequestHandler):
    def do_POST(self):
        d = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 20000)))
        r = json.dumps({"salida": ejecutar(d["tipo"], d["entrada"], d["flag"])}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(r))); self.end_headers(); self.wfile.write(r)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer((os.environ.get("ESCUCHAR", "0.0.0.0"), 9009), Pedido).serve_forever()
