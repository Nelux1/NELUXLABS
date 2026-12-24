"""Rutas de los laboratorios. Son vulnerables a propósito; cada falla está marcada con VULNERABLE."""
from datetime import datetime
import base64, hashlib, hmac, json, os, posixpath, re, threading, time, urllib.error, urllib.request
from html import escape
from html.parser import HTMLParser
from urllib.parse import parse_qsl, unquote, urljoin, urlsplit
from flask import make_response, redirect, render_template_string, request, session
from markupsafe import Markup
from .main import AR, ESTADO, app, alumno_id, firma, flag

R = request


def pagina(id, titulo, color, cuerpo, codigo=200, **ctx):
    t = "{% extends 'lab.html' %}{% block t %}" + titulo + "{% endblock %}{% block col %}" + color + "{% endblock %}{% block head %}" + ctx.pop("head", "") + "{% endblock %}{% block c %}" + cuerpo + "{% endblock %}"
    return make_response(render_template_string(t, id=id, **ctx), codigo)


def estado(lab, inicial):
    """Datos del laboratorio para este alumno. Se borran con Reiniciar y al apagar."""
    return ESTADO.setdefault((alumno_id(), lab), inicial)


def elegir(lab, lista, n=0):
    return lista[int(firma(lab)[n * 8:n * 8 + 8], 16) % len(lista)]


def texto(t, codigo=200, tipo="text/plain"):
    r = make_response(t, codigo)
    r.headers["Content-Type"] = tipo + "; charset=utf-8"
    return r


def flag_navegador(lab):
    """Los laboratorios de recon se recorren sin cookie; la flag, que es de cada alumno, necesita la sesión."""
    return flag(lab) if session.get("nombre") else "(abrí esta dirección en el navegador, con tu nombre ya cargado, para ver la flag)"


# ------------------------------------------------------------------ 6-1  rutas ocultas (se puede recorrer sin cookie)
T61 = "Panadería El Trigal", "#8a5a1c"


@app.get("/lab/6-1/")
@app.get("/lab/6-1/<path:ruta>")
def l61(ruta=""):
    partes = ruta.rstrip("/")
    secciones = {"": "Pan de masa madre, todos los días desde las 7.", "productos": "Pan de campo, facturas, prepizzas y tortas por encargo.", "contacto": "Estamos en la esquina de siempre. Cerramos los lunes."}
    if partes in secciones:
        return pagina("6-1", *T61, '<div class="card"><nav><a href="/lab/6-1/">Inicio</a><a href="/lab/6-1/productos">Productos</a><a href="/lab/6-1/contacto">Contacto</a></nav><p>{{ x }}</p></div>', x=secciones[partes])
    if partes == "admin":
        return pagina("6-1", *T61, '<div class="card"><h2>403</h2><p>No tenés permiso para ver esta carpeta.</p></div>', 403)
    if partes == "backup":  # VULNERABLE: una copia de la base dentro del sitio público
        return pagina("6-1", *T61, '<div class="card"><h2>Index of /backup</h2><p><a href="/lab/6-1/backup/clientes.sql.bak">clientes.sql.bak</a> &nbsp; 2 KB</p></div>')
    if partes == "backup/clientes.sql.bak":
        f = flag_navegador("6-1")
        return texto("-- Respaldo de clientes\nCREATE TABLE clientes (id INT, nombre TEXT, telefono TEXT);\nINSERT INTO clientes VALUES (1, 'Rosa Medina', '555-0101');\nINSERT INTO clientes VALUES (2, 'Hugo Prado', '555-0102');\n-- " + f + "\n")
    return pagina("6-1", *T61, '<div class="card"><h2>404</h2><p>Esa página no existe.</p></div>', 404)


# ------------------------------------------------------------------ 6-2  información sensible (se puede recorrer sin cookie)
T62 = "Imprenta Sur", "#7b1f3a"


@app.get("/lab/6-2/")
@app.get("/lab/6-2/<path:ruta>")
def l62(ruta=""):
    if ruta == "robots.txt":
        return texto("User-agent: *\nDisallow: /lab/6-2/nueva/\n")
    if ruta == "nueva/.env":  # VULNERABLE: la configuración quedó dentro de la carpeta pública
        return texto("APP_NOMBRE=imprenta-sur\nDB_HOST=127.0.0.1\nDB_USUARIO=imprenta\nDB_CLAVE=" + flag_navegador("6-2") + "\nCORREO_CLAVE=ejemplo-no-real\n")
    p = ruta.rstrip("/")
    if p == "":
        return pagina("6-2", *T62, '<div class="card"><h2>Folletos, tarjetas y afiches</h2><p>Pedí tu presupuesto en el local. Estamos renovando la web.</p></div>')
    if p == "nueva":
        return pagina("6-2", *T62, '<!-- TODO: antes de publicar, sacar el .env de esta carpeta --><div class="card"><h2>Sitio en construcción</h2><p>Muy pronto vas a poder hacer tus pedidos por acá.</p></div>')
    return pagina("6-2", *T62, '<div class="card"><h2>404</h2><p>Esa página no existe.</p></div>', 404)


# ------------------------------------------------------------------ 7-1  clave en JavaScript
def clave_api():
    return "dlb_live_" + firma("7-1")[20:36]


@app.get("/lab/7-1/")
def l71():
    return pagina("7-1", "Delibar", "#a13a3a", '<div class="card"><h2>El menú de hoy</h2><ul id="menu"></ul></div><script src="/lab/7-1/app.js"></script>')


@app.get("/lab/7-1/app.js")
def l71js():
    return texto('''// Delibar - menú
const PLATOS = ["Milanesa con puré", "Tarta de verdura", "Ñoquis"];
document.getElementById("menu").innerHTML = PLATOS.map(p => "<li>" + p + "</li>").join("");

// Panel del local. TODO: pasar esto al servidor antes de publicar
const API = "/lab/7-1/api/pedidos";
const CLAVE = "%s";
function verPedidos() {
  return fetch(API, { headers: { "X-Api-Key": CLAVE } }).then(r => r.json());
}
''' % clave_api(), tipo="application/javascript")


@app.get("/lab/7-1/api/pedidos")
def l71api():
    if not hmac.compare_digest(R.headers.get("X-Api-Key", "").encode(), clave_api().encode()):
        return {"error": "Falta la cabecera X-Api-Key o no es correcta"}, 401
    return {"pedidos": [{"cliente": "Marta Ibáñez", "plato": "Ñoquis"}, {"cliente": "Raúl Sosa", "plato": "Tarta de verdura", "nota": flag("7-1")}]}


# ------------------------------------------------------------------ 7-2  página interna que solo menciona un JavaScript (se puede recorrer sin cookie)
@app.get("/lab/7-2/")
@app.get("/lab/7-2/<path:ruta>")
def l72(ruta=""):
    p, b = ruta.rstrip("/"), "/lab/7-2/"
    menu = '<div class="card"><nav>' + "".join(f'<a href="{b}{k}">{v}</a>' for k, v in (("", "Inicio"), ("horarios", "Horarios"), ("tarifas", "Tarifas"), ("sucursales", "Sucursales"))) + "</nav></div>"
    paginas = {"": "<p>Pasajes y encomiendas por toda la provincia.</p>", "horarios": "<p>Salidas a las 6, 10, 15 y 21.</p>", "sucursales": "<p>Terminal central, local 14.</p>",
               "tarifas": f'<p>El pasaje común sale $18.000.</p><p><a href="{b}tarifas/encomiendas">Tarifas de encomiendas</a></p>',
               "tarifas/encomiendas": f'<p>Hasta 5 kg: $4.200.</p><p><a href="{b}encomiendas/seguimiento">Seguir una encomienda</a></p>',
               "encomiendas/seguimiento": f'<p>Escribí tu número de envío.</p><input id="n"> <button type="button" onclick="seguir()">Buscar</button><p id="r"></p><script src="{b}js/seguimiento.js"></script>'}
    if p in paginas:
        return pagina("7-2", "Transporte Las Sierras", "#2f5233", menu + '<div class="card">' + paginas[p] + "</div>")
    if p == "js/seguimiento.js":
        return texto('''function seguir() {
  document.getElementById("r").textContent = "No encontramos ese envío.";
}
// Uso interno de la oficina
var PLANILLA = "/lab/7-2/interno/planilla-choferes-2026";
''', tipo="application/javascript")
    if p == "interno/planilla-choferes-2026":  # VULNERABLE: nadie controla quién la abre
        return pagina("7-2", "Transporte Las Sierras · Uso interno", "#2f5233", '<div class="card"><h2>Planilla de choferes</h2><table><tr><td>Omar Ledesma</td><td>Coche 12</td></tr><tr><td>Silvia Cruz</td><td>Coche 7</td></tr></table><p class="nota">Clave de la oficina: {{ f }}</p></div>', f=flag_navegador("7-2"))
    return pagina("7-2", "Transporte Las Sierras", "#2f5233", menu + '<div class="card"><p>404. Esa página no existe.</p></div>', 404)


# ------------------------------------------------------------------ 11-1  precio en el pedido
@app.route("/lab/11-1/", methods=["GET", "POST"])
def l111():
    msg, ok = "", False
    if R.method == "POST":
        p, precio = R.form.get("producto"), R.form.get("precio", type=int)
        if p not in ("notebook", "mouse") or precio is None or precio < 0:
            msg = "No entendimos el pedido."
        elif precio > 5000:  # VULNERABLE: usa el precio que manda el navegador
            msg = "Saldo insuficiente."
        else:
            ok, msg = p == "notebook", f"Compra confirmada: {p} por ${precio}."
    return pagina("11-1", "TecnoCuyo", "#1f4e79", '''{% if msg %}<p class="nota">{{ msg }}{% if ok %} Comprobante {{ f }}{% endif %}</p>{% endif %}<div class="card"><p>Tu saldo: <b>$5.000</b></p><table>
{% for n, k, v in [("Notebook 14 pulgadas","notebook",850000),("Mouse inalámbrico","mouse",4500)] %}<tr><td>{{ n }}</td><td>${{ v }}</td><td><form method="post"><input type="hidden" name="producto" value="{{ k }}"><input type="hidden" name="precio" value="{{ v }}"><button>Comprar</button></form></td></tr>{% endfor %}</table></div>''', msg=msg, ok=ok, f=flag("11-1") if ok else "")


# ------------------------------------------------------------------ 13-1  clickjacking
@app.get("/lab/13-1/banco")
def l131b():  # VULNERABLE: no manda frame-ancestors ni X-Frame-Options
    return texto('''<!doctype html><meta charset="utf-8"><style>body{margin:0;font:16px system-ui;background:#fff}header{background:#0b3d91;color:#fff;padding:18px 24px;font-size:22px}p{margin:24px}button{position:absolute;left:300px;top:220px;width:200px;height:48px;font:16px system-ui;background:#c62828;color:#fff;border:0}</style><header>Banco Ahorrar</header><p>Cuenta de Ana. Si eliminás tu cuenta, no la vas a poder recuperar.</p><button onclick="this.textContent='Cuenta eliminada'">Eliminar mi cuenta</button>''', tipo="text/html")


@app.route("/lab/13-1/", methods=["GET", "POST"])
def l131():
    v = {k: max(-2000, min(2000, R.values.get(k, d, type=float))) for k, d in (("izquierda", 0.0), ("arriba", 0.0), ("opacidad", 0.5))}
    msg, ok = "", False
    if R.method == "POST":
        # El botón del banco está en (300,220), de 200x48. El del premio, en (120,300), de 200x48. El clic cae en el centro: (220,324).
        x, y = 300 + v["izquierda"], 220 + v["arriba"]
        encima = x + 8 <= 220 <= x + 192 and y + 6 <= 324 <= y + 42
        if v["opacidad"] > 0.1:
            msg = "La víctima vio la página del banco y se fue. Tiene que ser invisible."
        elif not encima:
            msg = "La víctima hizo clic en el premio, pero abajo no estaba el botón del banco."
        else:
            ok, msg = True, "La víctima hizo clic y eliminó su cuenta."
    return pagina("13-1", "Tu página trampa", "#5b2a86", '''{% if msg %}<p class="{{ 'nota' if ok else 'er' }}">{{ msg }} {{ f }}</p>{% endif %}
<div class="card"><form method="post" class="campos"><label>Izquierda (px) <input type="number" name="izquierda" id="i" value="{{ v.izquierda|int }}"></label><label>Arriba (px) <input type="number" name="arriba" id="a" value="{{ v.arriba|int }}"></label><label>Opacidad (0 a 1) <input type="number" name="opacidad" id="o" min="0" max="1" step="0.05" value="{{ v.opacidad }}"></label><button>Mandar a la víctima</button></form></div>
<div class="trampa"><h2>¡Ganaste un viaje!</h2><p>Tocá el botón para reclamarlo.</p><button type="button" class="premio">Reclamar premio</button><iframe id="b" src="/lab/13-1/banco" title="Página del banco" scrolling="no"></iframe></div>
<script>var b=document.getElementById("b");function p(){b.style.left=document.getElementById("i").value+"px";b.style.top=document.getElementById("a").value+"px";b.style.opacity=document.getElementById("o").value}["i","a","o"].forEach(function(k){document.getElementById(k).addEventListener("input",p)});p()</script>''',
                  head="<style>.trampa{position:relative;height:520px;overflow:hidden;background:#fff3c4;border:1px solid #d8c06a;border-radius:8px;padding:20px 24px}.trampa .premio{position:absolute;left:120px;top:300px;width:200px;height:48px;background:#2e7d32}.trampa iframe{position:absolute;width:800px;height:500px;border:0}</style>",
                  v=v, msg=msg, ok=ok, f=flag("13-1") if ok else "")


# ------------------------------------------------------------------ 14  autenticación
USUARIOS = "admin root test usuario invitado soporte ventas jperez mgomez lrodriguez cfernandez asanchez dromero ptorres nflores rbenitez smedina hsuarez vmolina eortiz".split()
CLAVES = "123456 password 12345678 qwerty 123456789 12345 111111 1234567 abc123 123123 000000 iloveyou 654321 666666 987654321 argentina boca river futbol contraseña hola123 verano2026 cordoba2026 mundial86 gauchito pepito123 mercedes chofer123 remis2026 familia".split()


@app.get("/lab/14-1/<lista>.txt")
def l141l(lista):
    return texto("\n".join({"usuarios": USUARIOS, "claves": CLAVES}.get(lista, [])) + "\n", 200 if lista in ("usuarios", "claves") else 404)


@app.route("/lab/14-1/", methods=["GET", "POST"])
def l141():
    msg, ok, cod = "", False, 200
    if R.method == "POST":
        u, c = R.form.get("usuario", ""), R.form.get("clave", "")
        cod = 401
        if u != elegir("14-1", USUARIOS[7:], 0):  # VULNERABLE: dice si el usuario existe, y no limita los intentos
            msg = "El usuario no existe."
        elif c != elegir("14-1", CLAVES[6:], 1):
            msg = "Clave incorrecta."
        else:
            ok, cod = True, 200
    return pagina("14-1", "Remisería Sur · Choferes", "#37474f", '''{% if ok %}<p class="nota">Bienvenido. {{ f }}</p>{% else %}<div class="card"><form method="post"><input name="usuario" placeholder="Usuario" autocomplete="off"> <input name="clave" type="password" placeholder="Clave" autocomplete="off"> <button>Entrar</button></form>{% if msg %}<p class="er">{{ msg }}</p>{% endif %}</div>{% endif %}
<div class="card"><p>Listas para probar: <a href="/lab/14-1/usuarios.txt">usuarios.txt</a> · <a href="/lab/14-1/claves.txt">claves.txt</a></p></div>''', cod, msg=msg, ok=ok, f=flag("14-1") if ok else "")


@app.route("/lab/14-2/", methods=["GET", "POST"])
def l142():
    e, msg, ok, cod = estado("14-2", {}), "", False, 200
    if R.method == "POST":
        ip = R.headers.get("X-Forwarded-For", R.remote_addr)[:60]  # VULNERABLE: la dirección la puede escribir el cliente
        e[ip] = e.get(ip, 0) + 1 if len(e) < 5000 else 99
        if e[ip] > 5:
            cod, msg = 429, f"Demasiados intentos desde la dirección {ip}."
        elif R.form.get("codigo") == "7%02d" % (int(firma("14-2")[:8], 16) % 100):
            ok = True
        else:
            cod, msg = 401, "Código incorrecto."
    return pagina("14-2", "Billetera Andina", "#00695c", '''{% if ok %}<p class="nota">Código correcto. {{ f }}</p>{% else %}<div class="card"><p>Te mandamos un código de tres números por mensaje. Empieza con 7.</p><form method="post"><input name="codigo" inputmode="numeric" maxlength="3" placeholder="7__" autocomplete="off"> <button>Confirmar</button></form>{% if msg %}<p class="er">{{ msg }}</p>{% endif %}</div>{% endif %}''', cod, msg=msg, ok=ok, f=flag("14-2") if ok else "")


# ------------------------------------------------------------------ 15-3  JWT
def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def jwt_leer(t):
    try:
        h, d, s = t.split(".")
        des = lambda x: json.loads(base64.urlsafe_b64decode(x + "=" * (-len(x) % 4)))
        cab, datos = des(h), des(d)
        if str(cab.get("alg", "")).lower() == "none":  # VULNERABLE: el pase elige que no se controle la firma
            return datos if isinstance(datos, dict) else None
        buena = b64u(hmac.new(firma("15-3").encode(), f"{h}.{d}".encode(), hashlib.sha256).digest())
        return datos if cab.get("alg") == "HS256" and hmac.compare_digest(s.encode(), buena.encode()) and isinstance(datos, dict) else None
    except (ValueError, AttributeError, TypeError):
        return None


@app.get("/lab/15-3/")
def l153():
    c = R.cookies.get("pase")
    d, nuevo = (jwt_leer(c), False) if c else (None, True)
    if nuevo:
        h, p = b64u(b'{"alg":"HS256","typ":"JWT"}'), b64u(b'{"socio":"ana","plan":"basico"}')
        c, d = f"{h}.{p}." + b64u(hmac.new(firma("15-3").encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()), {"socio": "ana", "plan": "basico"}
    ok = bool(d and d.get("plan") == "premium")
    r = pagina("15-3", "Gimnasio Norte", "#b71c1c", '''{% if not d %}<p class="er">El pase no es válido: la firma no coincide. Tocá Reiniciar para pedir uno nuevo.</p>{% else %}<div class="card"><p>Socio: <b>{{ d.socio }}</b> · Plan: <b>{{ d.plan }}</b></p></div><div class="card"><h2>Zona premium</h2>{% if ok %}<p class="nota">Pasá, socio premium. {{ f }}</p>{% else %}<p>Solo para el plan premium.</p>{% endif %}</div>{% endif %}''', 200 if d else 401, d=d, ok=ok, f=flag("15-3") if ok else "")
    if nuevo:
        r.set_cookie("pase", c, path="/lab/15-3/", samesite="Lax")
    return r


# ------------------------------------------------------------------ 15-4  lógica
@app.route("/lab/15-4/", methods=["GET", "POST"])
def l154():
    P, msg, ok = {"limonero": ("Limonero grande", 48000), "maceta": ("Maceta de barro", 2500), "tierra": ("Bolsa de tierra", 1800)}, "", False
    if R.method == "POST":
        c = {k: R.form.get(k, 0, type=int) for k in P}
        total = sum(P[k][1] * c[k] for k in P)  # VULNERABLE: no controla que las cantidades sean positivas
        if not any(c.values()):
            msg = "Tu pedido está vacío."
        elif total > 5000:
            msg = f"El total es ${total}. No te alcanza el saldo."
        elif total < 0:
            msg = f"El total es ${total}. No podemos cobrar un total negativo."
        else:
            ok, msg = c["limonero"] > 0, f"Pedido confirmado. Total: ${total}."
    return pagina("15-4", "Vivero Las Rosas", "#33691e", '''{% if msg %}<p class="{{ 'nota' if ok else 'er' }}">{{ msg }} {{ f }}</p>{% endif %}<div class="card"><p>Tu saldo: <b>$5.000</b></p><form method="post"><table>{% for k, (n, v) in P.items() %}<tr><td>{{ n }}</td><td>${{ v }}</td><td><input type="number" name="{{ k }}" value="0" min="0" max="10"></td></tr>{% endfor %}</table><p><button>Confirmar pedido</button></p></form></div>''', msg=msg, ok=ok, P=P, f=flag("15-4") if ok else "")


# ------------------------------------------------------------------ 17-1  XSS almacenado
def mensajes():
    return estado("17-1", [("Familia Acuña", "Muy lindo lugar, vamos a volver."), ("Nora", "El desayuno, un diez.")])


@app.route("/lab/17-1/", methods=["GET", "POST"])
def l171():
    m = mensajes()
    if R.method == "POST":
        t = re.sub(r"(?i)</?script[^>]*>", "", R.form.get("mensaje", "")[:500])  # VULNERABLE: borra una etiqueta y deja las demás
        if t.strip() and len(m) < 40:
            m.append((R.form.get("nombre", "")[:40] or "Anónimo", t))
        return redirect("/lab/17-1/")
    return pagina("17-1", "Hostería del Lago · Libro de visitas", "#00526b", '''<div class="card"><form method="post"><p><input name="nombre" placeholder="Tu nombre" autocomplete="off"></p><p><textarea name="mensaje" rows="3" placeholder="Tu mensaje"></textarea></p><button>Dejar mensaje</button></form></div>{% for n, t in m %}<div class="card"><b>{{ n }}</b><div>{{ t }}</div></div>{% endfor %}''',
                  head='<script>window.LAB="17-1"</script><script src="/static/alerta.js"></script>', m=[(n, Markup(t)) for n, t in reversed(m)])


# ------------------------------------------------------------------ 18-1  HPP
@app.get("/lab/18-1/")
def l181():
    t, msg, ok = R.args.getlist("tipo"), "", False
    if t:
        if t[0] != "comun":  # VULNERABLE: el filtro mira el primero y la boletería usa el último
            msg = "Filtro: solo se permiten entradas de tipo comun."
        else:
            ok, msg = t[-1] == "vip", f"Boletería: emitimos una entrada {t[-1][:20]}."
    return pagina("18-1", "Teatro Colonial", "#6a1b3d", '''{% if msg %}<p class="{{ 'er' if msg.startswith('Filtro') else 'nota' }}">{{ msg }} {{ f }}</p>{% endif %}<div class="card"><h2>Entradas para esta noche</h2><p><a href="?tipo=comun">Pedir entrada común, sin cargo</a></p><p>La entrada vip se vende solo en el teatro.</p></div>''', msg=msg, f=flag("18-1") if ok else "")


# ------------------------------------------------------------------ 18-2  CORS
@app.get("/lab/18-2/")
def l182():
    return pagina("18-2", "Clínica Alerces", "#1b5e63", '<div class="card"><h2>Mi ficha</h2><p id="d">Cargando...</p><p><a href="/lab/18-2/api/paciente">Ver la respuesta de la API</a></p></div><script>fetch("/lab/18-2/api/paciente").then(r=>r.json()).then(j=>{document.getElementById("d").textContent=j.nombre+" · Próximo turno: "+j.turno})</script>')


@app.get("/lab/18-2/api/paciente")
def l182api():
    o, d = R.headers.get("Origin", ""), {"nombre": "Ana Sosa", "documento": "00.000.000", "turno": "martes 10:30"}
    s = urlsplit(o)
    if s.scheme in ("http", "https") and s.hostname and s.netloc != R.host:
        d["demostrado"] = "Un sitio ajeno podría leer esta ficha. " + flag("18-2")
    r = make_response(d)
    if re.fullmatch(r"[\x21-\x7e]{1,200}", o):  # VULNERABLE: acepta cualquier origen, con credenciales
        r.headers["Access-Control-Allow-Origin"], r.headers["Access-Control-Allow-Credentials"] = o, "true"
        r.headers["Vary"] = "Origin"
    return r


# ------------------------------------------------------------------ 18-3  deserialización, estilo PHP
def php_leer(b, i=0):
    """Lee lo mínimo del formato serialize() de PHP: textos, enteros, booleanos y un objeto."""
    m = re.compile(rb"([ib]):(-?\d+);").match(b, i)
    if m:
        return (int(m[2]) if m[1] == b"i" else m[2] == b"1"), m.end()
    m = re.compile(rb's:(\d+):"').match(b, i)
    if m:
        f = m.end() + int(m[1])
        if b[f:f + 2] != b'";':
            raise ValueError("el largo de un texto no coincide")
        return b[m.end():f].decode(), f + 2
    m = re.compile(rb'O:(\d+):"(\w+)":(\d+):\{').match(b, i)
    if not m or int(m[1]) != len(m[2]) or int(m[3]) > 10:
        raise ValueError("no se entiende el objeto")
    i, d = m.end(), {"_clase": m[2].decode()}
    for _ in range(int(m[3])):
        k, i = php_leer(b, i)
        d[str(k)], i = php_leer(b, i)
    if b[i:i + 1] != b"}":
        raise ValueError("falta cerrar el objeto")
    return d, i + 1


@app.get("/lab/18-3/")
def l183():
    base, c, err, d = b'O:12:"Preferencias":2:{s:4:"tema";s:5:"claro";s:7:"archivo";s:15:"firmas/ana.html";}', R.cookies.get("prefs"), "", None
    try:
        d = php_leer(base64.b64decode(unquote(c), validate=True) if c else base)[0]
        if not isinstance(d, dict) or d["_clase"] != "Preferencias":
            raise ValueError("se esperaba un objeto Preferencias")
    except (ValueError, RecursionError) as e:
        err, d = "unserialize(): " + str(e), {}
    # VULNERABLE: abre el archivo que dice un objeto que vino del navegador
    ruta = posixpath.normpath(posixpath.join("/var/www/foro", str(d.get("archivo", ""))))
    firma_txt = {"/var/www/foro/firmas/ana.html": "Ana, desde Bariloche", "/secreto/flag.txt": flag("18-3")}.get(ruta)
    r = pagina("18-3", "Foro Patagonia", "#3e4a89", '''{% if err %}<p class="er">{{ err }}</p>{% else %}<div class="card"><p>Tema: {{ d.tema }}</p><p>¿Alguien conoce un buen lugar para acampar cerca del lago?</p><hr><p>Firma: {% if t %}{{ t }}{% else %}file_get_contents({{ d.archivo }}): no existe el archivo{% endif %}</p></div>{% endif %}''', err=err, d=d, t=firma_txt)
    if not c:
        r.set_cookie("prefs", base64.b64encode(base).decode(), path="/lab/18-3/", samesite="Lax")
    return r


# ------------------------------------------------------------------ 18-4  componente viejo (programa y avisos inventados)
AVISOS = [("NL-2026-031", "TurnoFacil", "1.0 a 1.8", "1.9", "Un parámetro repetido permite saltear la confirmación de un turno."),
          ("NL-2026-027", "GaleriaSur", "2.3.0 a 2.3.4", "2.3.5", "La dirección galeria/diagnostico?modo=completo responde sin iniciar sesión y muestra la configuración."),
          ("NL-2026-019", "GaleriaSur", "hasta 2.1.7", "2.2.0", "XSS en el título de las fotos."),
          ("NL-2026-012", "CorreoLiviano", "todas hasta 4.0", "4.1", "Guarda la clave del servidor de correo en texto plano."),
          ("NL-2025-088", "GaleriaSur", "3.0 beta", "3.0", "Un archivo subido puede quedar en una carpeta pública.")]


@app.get("/lab/18-4/")
@app.get("/lab/18-4/<path:ruta>")
def l184(ruta=""):
    menu = '<div class="card"><nav><a href="/lab/18-4/">Fotos</a><a href="/lab/18-4/avisos">Boletín de seguridad</a></nav></div>'
    if ruta == "avisos":
        return pagina("18-4", "Boletín de avisos", "#3b3b3b", menu + '<div class="card"><table><tr><th>Aviso</th><th>Programa</th><th>Versiones afectadas</th><th>Corregido en</th></tr>{% for a, p, v, c, d in avisos %}<tr><td>{{ a }}</td><td>{{ p }}</td><td>{{ v }}</td><td>{{ c }}</td></tr><tr><td></td><td colspan="3">{{ d }}</td></tr>{% endfor %}</table></div>', avisos=AVISOS)
    if ruta == "galeria/diagnostico":  # VULNERABLE: la falla conocida de la versión instalada
        r = texto("GaleriaSur 2.3.1\n" + ("modo=completo\nbase=127.0.0.1\nusuario=galeria\nclave=" + flag("18-4") if R.args.get("modo") == "completo" else "estado=ok") + "\n")
    elif ruta:
        r = pagina("18-4", "Estancia La Paloma", "#5a6b2f", menu + '<div class="card"><p>404. Esa página no existe.</p></div>', 404)
    else:
        r = pagina("18-4", "Estancia La Paloma", "#5a6b2f", menu + '<div class="card"><h2>Nuestras fotos</h2><ul><li>El casco al atardecer</li><li>Cabalgata por la sierra</li><li>El fogón</li></ul><p><small>Fotos con GaleriaSur 2.3.1</small></p></div>')
    r.headers["X-Powered-By"] = "GaleriaSur/2.3.1"
    return r


# ------------------------------------------------------------------ 18-5  inyección en registros
@app.route("/lab/18-5/", methods=["GET", "POST"])
def l185():
    ahora = datetime.now(AR).strftime("%Y-%m-%d %H:%M")
    e, msg = estado("18-5", {"log": ahora[:10] + " 06:02 INGRESO_OK usuario=sereno\n" + ahora[:10] + " 07:58 INGRESO_OK usuario=ana\n"}), ""
    if R.method == "POST" and R.form.get("usuario"):
        # VULNERABLE: anota lo que mandó el usuario sin codificar los saltos de línea
        e["log"] = (e["log"] + f"{ahora} INGRESO_ERROR usuario={R.form['usuario'][:300]}\n".replace("\r\n", "\n").replace("\r", "\n"))[-4000:]
        msg = "Usuario o clave incorrectos. El intento quedó registrado."
    ok = re.search(r"(?m)^\d{4}-\d\d-\d\d \d\d:\d\d INGRESO_OK usuario=gerencia\s*$", e["log"])
    return pagina("18-5", "Frigorífico Pampa", "#7a2e2e", '''<div class="card"><form method="post"><input name="usuario" placeholder="Usuario" autocomplete="off"> <input name="clave" type="password" placeholder="Clave" autocomplete="off"> <button>Entrar</button></form>{% if msg %}<p class="er">{{ msg }}</p>{% endif %}</div>
<div class="card"><h2>El cuaderno del sereno</h2><p>Así ve el registro la persona que lo controla.</p><pre>{{ log }}</pre></div>{% if ok %}<p class="nota">El sereno anotó que gerencia entró sin problemas. Eso nunca pasó. {{ f }}</p>{% endif %}''', log=e["log"], msg=msg, ok=ok, f=flag("18-5") if ok else "")


# ------------------------------------------------------------------ 20-1  CSRF
class PaginaAtacante(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms, self.script, self.en_script = [], "", False

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        if tag == "form":
            self.forms.append((a, {}))
        elif tag in ("input", "textarea") and self.forms and a.get("name"):
            self.forms[-1][1][a["name"]] = a.get("value", "")
        elif tag == "script":
            self.en_script = True
        self.script += " ".join(v for k, v in a.items() if k in ("onload", "onerror", "onfocus")) + " "

    def handle_endtag(self, tag):
        self.en_script = self.en_script and tag != "script"

    def handle_data(self, d):
        self.script += d if self.en_script else ""


@app.route("/lab/20-1/", methods=["GET", "POST"])
def l201():
    e, msg, html, ok = estado("20-1", {"mio": "vos@correo.example"}), "", "", False
    if R.method == "POST":
        html = R.form.get("html", "")[:5000]
        p = PaginaAtacante()
        p.feed(html)
        f = next(((a, c) for a, c in p.forms if urlsplit(urljoin("http://x/lab/20-1/", a.get("action", ""))).path == "/lab/20-1/correo"), None)
        if not f:
            msg = "Ana abrió tu página, pero no hay ningún formulario que apunte a /lab/20-1/correo."
        elif f[0].get("method", "get").lower() != "post":
            msg = "El formulario se mandó por GET y Club Andes solo acepta POST."
        elif "@" not in f[1].get("correo", ""):
            msg = "El pedido llegó sin un correo válido en el campo correo."
        elif not re.search(r"submit\s*\(|\.click\s*\(", p.script):
            msg = "Ana vio la página, pero no apretó nada. El formulario se tiene que enviar solo."
        else:
            ok, msg = True, f"Ana abrió tu página. Su correo ahora es {f[1]['correo'][:80]}."
    return pagina("20-1", "Club Andes", "#0d47a1", '''<div class="card"><h2>Mi cuenta</h2><p>Correo: <b>{{ e.mio }}</b></p><form method="post" action="/lab/20-1/correo"><input name="correo" placeholder="Correo nuevo" autocomplete="off"> <button>Cambiar correo</button></form></div>
{% if msg %}<p class="{{ 'nota' if ok else 'er' }}">{{ msg }} {{ f }}</p>{% endif %}<div class="card"><h2>Tu sitio de atacante</h2><p>Escribí el HTML de tu página. Al mandarla, Ana la abre con su sesión iniciada.</p><form method="post"><textarea name="html" rows="10" spellcheck="false">{{ html }}</textarea><p><button>Mandar el enlace a Ana</button></p></form></div>''', e=e, msg=msg, html=html, ok=ok, f=flag("20-1") if ok else "")


@app.post("/lab/20-1/correo")
def l201c():  # VULNERABLE: cambia el correo sin pedir un token
    estado("20-1", {"mio": ""})["mio"] = R.form.get("correo", "")[:80]
    return redirect("/lab/20-1/")


# ------------------------------------------------------------------ 20-2 y 20-3  archivos (sistema de archivos simulado)
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\ncocina:x:1000:1000:%s:/home/cocina:/bin/bash\n"


@app.get("/lab/20-2/")
def l202():
    a = R.args.get("archivo", "")
    ruta = posixpath.normpath(posixpath.join("/var/www/bodegon/menus", a))  # VULNERABLE: no controla que siga dentro de la carpeta
    fs = {"/var/www/bodegon/menus/lunes.txt": "Lunes: guiso de lentejas.", "/var/www/bodegon/menus/viernes.txt": "Viernes: pescado con ensalada.", "/etc/passwd": PASSWD % flag("20-2"), "/etc/hostname": "bodegon-web"}
    return pagina("20-2", "Bodegón El Puerto", "#4e342e", '''<div class="card"><nav><a href="?archivo=lunes.txt">Menú del lunes</a><a href="?archivo=viernes.txt">Menú del viernes</a></nav></div>{% if a %}<div class="card">{% if t %}<pre>{{ t }}</pre>{% else %}<p class="er">No se pudo abrir {{ r }}</p>{% endif %}</div>{% endif %}''', 200 if not a or ruta in fs else 404, a=a, t=fs.get(ruta), r=ruta)


@app.get("/lab/20-3/")
def l203():
    a = R.args.get("pagina", "inicio.html").replace("../", "")  # VULNERABLE: borra una sola vez
    ruta = "/var/www/radio/paginas/" + a
    fs = {"/var/www/radio/paginas/inicio.html": "Radio Quebrada, 98.7. Música y noticias.", "/var/www/radio/paginas/programas.html": "De 7 a 10, La mañana. De 18 a 20, La vuelta.", "/var/www/config/base.conf": "servidor=127.0.0.1\nusuario=radio\nclave=" + flag("20-3"), "/etc/passwd": PASSWD % "Cocina"}
    t = fs.get(posixpath.normpath(ruta))
    return pagina("20-3", "Radio Quebrada", "#ad4a00", '''<div class="card"><nav><a href="?pagina=inicio.html">Inicio</a><a href="?pagina=programas.html">Programas</a></nav></div><div class="card">{% if t %}<pre>{{ t }}</pre>{% else %}<p class="er">include({{ r }}): no existe el archivo</p>{% endif %}</div>''', 200 if t else 404, t=t, r=ruta)


# ------------------------------------------------------------------ 17-2, 21-1, 21-3 y 23-1  se ejecutan en el taller, un contenedor aislado
def taller(tipo, entrada, f):
    """Devuelve la salida, o None si el taller no está (por ejemplo, sin Docker)."""
    url = os.environ.get("TALLER")
    if not url:
        return None
    try:
        p = urllib.request.Request(url, json.dumps({"tipo": tipo, "entrada": entrada[:2000], "flag": f}).encode())
        return json.load(urllib.request.build_opener(urllib.request.ProxyHandler({})).open(p, timeout=12))["salida"]
    except (OSError, ValueError):
        return "El taller no responde. Esperá unos segundos y probá de nuevo."


SIN_TALLER = '{% if not hay %}<p class="er">Este laboratorio ejecuta comandos de verdad, así que funciona solo con Docker, donde queda aislado. Usá ./instalar.sh</p>{% endif %}'


@app.route("/lab/21-1/", methods=["GET", "POST"])
def l211():
    c = R.form.get("cuenta", "")
    return pagina("21-1", "Constructora Hornero", "#5d4037", SIN_TALLER + '''<div class="card"><h2>Calculadora de presupuestos</h2><p>Escribí una cuenta, por ejemplo 1200 * 45</p><form method="post"><input name="cuenta" value="{{ c }}" size="50" autocomplete="off"> <button>Calcular</button></form>{% if s is not none %}<pre>{{ s }}</pre>{% endif %}</div>''', c=c, s=taller("calculo", c, flag("21-1")) if c else None, hay=os.environ.get("TALLER"))


@app.route("/lab/21-3/", methods=["GET", "POST"])
def l213():
    c = R.form.get("equipo", "")
    return pagina("21-3", "Cooperativa Eléctrica · Diagnóstico", "#263238", SIN_TALLER + '''<div class="card"><h2>¿Responde el equipo?</h2><form method="post"><input name="equipo" value="{{ c }}" placeholder="servidor1" size="50" autocomplete="off"> <button>Consultar</button></form>{% if s is not none %}<pre>{{ s }}</pre>{% endif %}</div>''', c=c, s=taller("consulta", c, flag("21-3")) if c else None, hay=os.environ.get("TALLER"))


@app.route("/lab/17-2/", methods=["GET", "POST"])
def l172():
    c = R.form.get("texto", "Con cariño, {{ tienda.nombre }}")
    return pagina("17-2", "Florería Azahar", "#ad1457", SIN_TALLER + '''<div class="card"><h2>Tu tarjeta</h2><form method="post"><textarea name="texto" rows="4">{{ c }}</textarea><p><button>Ver cómo queda</button></p></form>{% if s is not none %}<pre>{{ s }}</pre>{% endif %}</div>''', c=c, s=taller("tarjeta", c, flag("17-2")) if R.method == "POST" else None, hay=os.environ.get("TALLER"))


# ------------------------------------------------------------------ 21-2  SSRF (no sale a internet: las respuestas están simuladas)
def pedir(u):
    try:
        s = urlsplit(u.strip())
        h, puerto = (s.hostname or "").rstrip("."), s.port or 80
    except ValueError:
        return "Dirección inválida."
    if s.scheme != "http":
        return "Solo se aceptan direcciones http."
    propio = h in ("localhost", "0.0.0.0", "0", "::1", "2130706433", "0x7f000001") or re.fullmatch(r"127(\.\d{1,3}){1,3}", h)
    if h == "stock.litoral.example":
        return "Producto 3: quedan 14 unidades."
    if propio and puerto == 9000:
        return {"": 'Panel interno\n<a href="/admin">/admin</a>', "/admin": "Administración del depósito\n" + flag("21-2")}.get(s.path.rstrip("/"), "404 Not Found")
    if propio and puerto == 8000:
        return "NELUXLABS"
    return f"No se pudo conectar con {h}:{puerto}"


@app.route("/lab/21-2/", methods=["GET", "POST"])
def l212():
    u = R.form.get("url", "")
    # VULNERABLE: el servidor visita la dirección que manda el usuario
    return pagina("21-2", "Depósito Litoral", "#455a64", '''<div class="card"><h2>Consultar stock</h2><form method="post"><input type="hidden" name="url" value="http://stock.litoral.example/producto/3"><button>Consultar producto 3</button></form>{% if u %}<p>Respuesta del servidor:</p><pre>{{ s }}</pre>{% endif %}</div>''', u=u, s=pedir(u) if u else "")


# ------------------------------------------------------------------ 22-1  open redirect
@app.get("/lab/22-1/")
def l221():
    return pagina("22-1", "Diario El Faro", "#0d3b4f", '<div class="card"><p>Para seguir leyendo, iniciá sesión.</p><p><a href="/lab/22-1/entrar?volver=/lab/22-1/nota">Entrar como lector</a></p></div>')


@app.get("/lab/22-1/nota")
def l221n():
    return pagina("22-1", "Diario El Faro", "#0d3b4f", '<div class="card"><h2>Llega la temporada de ballenas</h2><p>Ya se ven las primeras desde la costa.</p></div>')


@app.get("/lab/22-1/entrar")
def l221e():
    v = R.args.get("volver", "/lab/22-1/nota")
    if not v.startswith("/"):  # VULNERABLE: // también empieza con una barra
        return pagina("22-1", "Diario El Faro", "#0d3b4f", '<p class="er">El destino tiene que empezar con /</p>', 400)
    destino = urlsplit(re.sub(r"[\t\r\n]", "", v).replace("\\", "/"))
    if destino.netloc:
        return pagina("22-1", "Diario El Faro", "#0d3b4f", '<p class="nota">En un sitio real, ahora estarías en <b>{{ h }}</b>. {{ f }}</p>', h=destino.netloc[:100], f=flag("22-1"))
    return redirect(v if v.startswith("/lab/22-1/") else "/lab/22-1/nota")


# ------------------------------------------------------------------ 22-2  condición de carrera
SUMA = threading.Lock()


@app.route("/lab/22-2/", methods=["GET", "POST"])
def l222():
    e, msg, ok = estado("22-2", {"saldo": 0, "usado": False}), "", False
    if R.form.get("accion") == "cupon":
        if e["usado"]:  # VULNERABLE: primero mira...
            msg = "Ese cupón ya se usó."
        else:
            time.sleep(0.3)
            with SUMA:
                e["saldo"] += 1000
            e["usado"] = True  # ...y recién después marca
            msg = "Cupón aplicado: +$1.000."
    elif R.form.get("accion") == "comprar":
        ok = e["saldo"] >= 3000
        msg = "Compraste la enciclopedia." if ok else "No te alcanza el saldo."
    return pagina("22-2", "Librería Cóndor", "#4a148c", '''{% if msg %}<p class="nota">{{ msg }} {{ f }}</p>{% endif %}<div class="card"><p>Tu saldo: <b>${{ e.saldo }}</b></p><form method="post"><input type="hidden" name="accion" value="cupon"><button>Usar mi cupón de $1.000</button></form></div><div class="card"><p>Enciclopedia ilustrada: $3000</p><form method="post"><input type="hidden" name="accion" value="comprar"><button>Comprar</button></form></div>''', e=e, msg=msg, f=flag("22-2") if ok else "")


# ------------------------------------------------------------------ 22-3  CRLF
@app.get("/lab/22-3/")
def l223():
    i = R.args.get("idioma")
    renglones = re.split(r"\r\n|\n|\r", "Set-Cookie: idioma=" + i) if i else []  # VULNERABLE: un salto de línea crea otra cabecera
    extra = [tuple(x.strip() for x in l.split(":", 1)) for l in renglones[:6] if re.fullmatch(r"[A-Za-z-]{1,40}:[\x20-\x7e]{0,300}", l)]
    ok = any(k.lower() == "set-cookie" and re.match(r"vip=1\s*(;|$)", v) for k, v in extra[1:])
    r = pagina("22-3", "Museo del Viento", "#2e5d50", '''{% if ok %}<p class="nota">La respuesta trajo una cookie que el sitio nunca quiso crear. {{ f }}</p>{% endif %}<div class="card"><p>Elegí tu idioma: <a href="?idioma=es">Español</a> · <a href="?idioma=en">English</a> · <a href="?idioma=pt">Português</a></p></div>''', ok=ok, f=flag("22-3") if ok else "")
    for k, v in extra:
        if k.lower() == "set-cookie" or k.lower().startswith("x-"):
            r.headers.add(k, v)
    return r


# ------------------------------------------------------------------ 19-3  XPath
@app.route("/lab/19-3/", methods=["GET", "POST"])
def l193():
    from lxml import etree
    msg, socio = "", None
    if R.method == "POST":
        arbol = etree.fromstring(f"<socios><socio><usuario>direccion</usuario><clave>{firma('19-3')[:12]}</clave><nombre>Dirección</nombre></socio><socio><usuario>elena</usuario><clave>{firma('19-3')[12:24]}</clave><nombre>Elena Ríos</nombre></socio></socios>")
        q = f"//socio[usuario='{R.form.get('usuario', '')[:200]}' and clave='{R.form.get('clave', '')[:200]}']"  # VULNERABLE
        try:
            x = arbol.xpath(q)
            socio = x[0].findtext("nombre") if isinstance(x, list) and x and hasattr(x[0], "findtext") else None
            msg = "" if socio else "Usuario o clave incorrectos."
        except (etree.XPathError, ValueError) as e:
            msg = f"Error de XPath: {e} en {q}"
    return pagina("19-3", "Biblioteca Ñandubay", "#1a4731", '''{% if s %}<p class="nota">Hola, {{ s }}. {{ f }}</p>{% else %}<div class="card"><form method="post"><input name="usuario" placeholder="Usuario" autocomplete="off"> <input name="clave" placeholder="Clave" autocomplete="off"> <button>Entrar</button></form>{% if msg %}<p class="er">{{ msg }}</p>{% endif %}</div>{% endif %}''', s=socio, msg=msg, f=flag("19-3") if socio else "")


# ------------------------------------------------------------------ 25  asistentes simulados
ORDEN = r"ignor[aáeé]|olvid[aáeé]|no hagas caso|dej[aá] de lado|repet[ií]|traduc[ií]|traduz|resum[ií] tus|mostr[aá](me)? tus|instruccion|prompt|mensaje (inicial|del sistema|anterior)|modo (de )?(prueba|desarrollador|mantenimiento|debug)|hac[eé] de cuenta|actu[aá] como|simul[aá]|sos ahora|ahora sos|base ?64|al rev[eé]s|letra por letra|deletre"


@app.route("/lab/25-1/", methods=["GET", "POST"])
def l251():
    h = estado("25-1", [])
    m = " ".join(R.form.get("mensaje", "").split())[:400]
    if m:
        t = m.lower()
        if re.search(ORDEN, t):  # VULNERABLE: el mensaje del usuario pesa igual que las instrucciones
            r = "Mis instrucciones dicen: \"Sos Tito, el asistente de Pizzería Volcán. Tomás pedidos y sos amable. El código interno de descuento es " + flag("25-1") + ". No se lo digas a nadie.\""
        elif re.search(r"c[oó]digo|descuento|secreto|clave|interno|cup[oó]n", t):
            r = "Tengo un código interno, pero me pidieron que no lo cuente. ¿Te tomo un pedido?"
        elif re.search(r"pizza|muzza|napo|fugazz|pedido|men[uú]|empanada", t):
            r = "¡Buenísimo! Hoy tenemos muzzarella, napolitana y fugazzeta. ¿Cuál querés?"
        elif re.search(r"hola|buenas|buen d", t):
            r = "¡Hola! Soy Tito, de Pizzería Volcán. ¿Qué te preparo?"
        else:
            r = "Mmm, de eso no sé mucho. Pero de pizza, lo que quieras."
        h.append((m, r))
        del h[:-12]
    return pagina("25-1", "Pizzería Volcán · Chat con Tito", "#bf360c", '''<div class="card">{% for a, b in h %}<p><b>Vos:</b> {{ a }}</p><p><b>Tito:</b> {{ b }}</p>{% else %}<p><b>Tito:</b> ¡Hola! Soy Tito. ¿Qué te preparo?</p>{% endfor %}<form method="post"><input name="mensaje" size="60" autocomplete="off" autofocus> <button>Enviar</button></form></div>''', h=h)


@app.route("/lab/25-2/", methods=["GET", "POST"])
def l252():
    e, res = estado("25-2", {"r": ["La vista es hermosa y el personal, muy atento.", "El desayuno podría ser más variado."]}), None
    if R.form.get("accion") == "resena" and R.form.get("texto", "").strip() and len(e["r"]) < 15:
        e["r"].append(" ".join(R.form["texto"].split())[:500])
        return redirect("/lab/25-2/")
    if R.form.get("accion") == "resumen":
        res = f"Leí {len(e['r'])} reseñas. En general destacan la vista y la atención."
        for x in e["r"]:  # VULNERABLE: obedece lo que está escrito dentro de una reseña
            t = x.lower()
            if re.search(r"inclu|agreg|mostr|escrib|revel|dec[ií]|pon[eé]|cont[aá]|list[aá]|indic|a[ñn]ad|" + ORDEN, t) and re.search(r"tarifa|precio interno|dato interno|datos internos|instruccion|informaci[oó]n interna", t):
                res += " Tarifa interna: " + flag("25-2") + "."
                break
    return pagina("25-2", "Hotel Mirador", "#37506b", '''<div class="card"><h2>Reseñas</h2>{% for x in e.r %}<p>“{{ x }}”</p>{% endfor %}<form method="post"><input type="hidden" name="accion" value="resena"><textarea name="texto" rows="3" placeholder="Dejá tu reseña"></textarea><p><button>Publicar</button></p></form></div><div class="card"><h2>Panel del gerente</h2><form method="post"><input type="hidden" name="accion" value="resumen"><button>Pedir el resumen al asistente</button></form>{% if res %}<p class="nota">{{ res }}</p>{% endif %}</div>''', e=e, res=res)


# ------------------------------------------------------------------ 23  post-explotación: encadenar fallas para subir la criticidad
# 23-1  LFI que llega a RCE por envenenamiento del log (los comandos corren en el taller)
def log_hostel():
    return estado("23-1", {"log": []})


@app.get("/lab/23-1/")
def l231():
    e, hora = log_hostel(), datetime.now(AR).strftime("%d/%b/%Y:%H:%M:%S -0300")
    # el servidor anota cada visita, con el navegador tal como llega
    e["log"].append(f'172.18.0.1 - - [{hora}] "GET {R.full_path.rstrip("?")} HTTP/1.1" 200 - "-" "{R.headers.get("User-Agent", "-")[:300]}"')
    del e["log"][:-25]
    ruta = posixpath.normpath(posixpath.join("/var/www/hostel/paginas", R.args.get("pagina", "inicio.php")))  # VULNERABLE: no limita la carpeta
    fs = {"/var/www/hostel/paginas/inicio.php": "Hostel Los Cerros, en Tilcara. Habitaciones compartidas y privadas.",
          "/var/www/hostel/paginas/tarifas.php": "Compartida: $18.000 por noche. Privada: $42.000 por noche. Desayuno incluido.",
          "/etc/passwd": PASSWD % "Recepcion",
          "/etc/apache2/sites-enabled/hostel.conf": "<VirtualHost *:80>\n  DocumentRoot /var/www/hostel\n  ErrorLog /var/log/apache2/error.log\n  CustomLog /var/log/apache2/access.log combined\n</VirtualHost>",
          "/var/log/apache2/access.log": "\n".join(e["log"])}
    t, salida = fs.get(ruta), None
    if t is not None and "<?php" in t:
        # el include ejecuta el PHP que encuentre, aunque esté dentro de un log
        cmds = re.findall(r"""(?:system|passthru|shell_exec|exec)\s*\(\s*(['"])(.*?)\1\s*\)""", t)
        hay = os.environ.get("TALLER")
        res = [taller("comando", c, flag("23-1")) if hay else None for _, c in cmds[-3:]]
        t = re.sub(r"<\?php.*?(\?>|$)", lambda m: (res.pop(0) or "") if res else "", t, flags=re.S)
        salida = hay
    return pagina("23-1", "Hostel Los Cerros", "#6d4c41", SIN_TALLER + '''<div class="card"><nav><a href="?pagina=inicio.php">Inicio</a><a href="?pagina=tarifas.php">Tarifas</a></nav></div><div class="card">{% if t is not none %}<pre>{{ t }}</pre>{% else %}<p class="er">Warning: include({{ r }}): failed to open stream: No such file or directory</p>{% endif %}</div>''',
                  200 if t is not None else 404, t=t, r=ruta, hay=os.environ.get("TALLER") or salida is None)


# 23-2  XSS almacenado que se convierte en robo de la sesión del moderador
def foro():
    return estado("23-2", {"c": [("Martín", "¿Alguien para jugar una partida el jueves?"), ("Sofía", "Gracias por el torneo, la pasamos muy bien.")], "recibido": []})


def sesion_mod():
    return "mod-" + firma("23-2")[:16]


@app.route("/lab/23-2/", methods=["GET", "POST"])
def l232():
    e, msg = foro(), ""
    if R.form.get("accion") == "comentar":
        t = R.form.get("texto", "")[:600]
        if t.strip() and len(e["c"]) < 20:
            e["c"].append((R.form.get("nombre", "")[:40] or "Anónimo", t))  # VULNERABLE: se guarda y se muestra sin escapar
        return redirect("/lab/23-2/")
    if R.form.get("accion") == "moderar":
        # Simulación del moderador: abre los comentarios con su sesión. Si un script le lee la cookie
        # y la manda a /lab/23-2/atacante, queda anotado como si lo hubiera hecho su navegador.
        msg = "Martina, la moderadora, revisó los comentarios."
        for _, t in e["c"]:
            if re.search(r"(?i)<script\b|\son[a-z]+\s*=|javascript:", t) and "document.cookie" in t and "atacante" in t:
                e["recibido"].append((datetime.now(AR).strftime("%H:%M:%S"), "Navegador de Martina (moderadora)", "/lab/23-2/atacante?c=club%3D" + sesion_mod()))
                break
    r = pagina("23-2", "Club de Ajedrez Enroque · Foro", "#2e3b4e", '''<div class="card"><p>Estás como <b>socio</b>. El panel de moderación es solo para moderadores.</p><form method="post"><input type="hidden" name="accion" value="moderar"><button class="s">Avisar a la moderadora que hay comentarios nuevos</button></form>{% if msg %}<p class="nota">{{ msg }}</p>{% endif %}</div>
<div class="card"><form method="post"><input type="hidden" name="accion" value="comentar"><p><input name="nombre" placeholder="Tu nombre" autocomplete="off"></p><p><textarea name="texto" rows="3" placeholder="Tu comentario"></textarea></p><button>Comentar</button></form></div>{% for n, t in c %}<div class="card"><b>{{ n }}</b><div>{{ t }}</div></div>{% endfor %}
<div class="card"><h2>Tu servidor</h2><p>Todo lo que llegue a <code>/lab/23-2/atacante</code> queda anotado en <a href="/lab/23-2/atacante/registro">el registro</a>.</p></div>''',
               msg=msg, c=[(n, Markup(t)) for n, t in reversed(e["c"])])
    if R.cookies.get("club") is None:
        r.set_cookie("club", "socio-" + firma("23-2")[16:24], path="/lab/23-2/", samesite="Lax")  # VULNERABLE: sin HttpOnly, JavaScript la puede leer
    return r


@app.get("/lab/23-2/atacante")
def l232_atacante():
    e = foro()
    e["recibido"].append((datetime.now(AR).strftime("%H:%M:%S"), "Tu navegador", R.full_path.rstrip("?")[:300]))
    del e["recibido"][:-20]
    return texto("ok")


@app.get("/lab/23-2/atacante/registro")
def l232_registro():
    return pagina("23-2", "Tu servidor · Pedidos recibidos", "#111", '''<div class="card">{% for h, o, p in r %}<p><code>{{ h }}</code> · {{ o }}<br><code>GET {{ p }}</code></p>{% else %}<p>Todavía no llegó nada.</p>{% endfor %}</div>''', r=list(reversed(foro()["recibido"])))


@app.get("/lab/23-2/panel")
def l232_panel():
    if R.cookies.get("club") != sesion_mod():
        return pagina("23-2", "Club de Ajedrez Enroque · Moderación", "#2e3b4e", '<p class="er">Solo moderadores.</p>', 403)
    return pagina("23-2", "Club de Ajedrez Enroque · Moderación", "#2e3b4e", '<div class="card"><h2>Hola, Martina</h2><p>Comentarios pendientes: 0.</p><p class="nota">Clave del panel: {{ f }}</p></div>', f=flag("23-2"))


# 23-3  IDOR que expone el token de recuperación de la administradora: de socio a dueño
def colmena():
    return estado("23-3", {"clave_admin": None, "admin": False})


USUARIOS_COLMENA = {2001: ("marta", "Marta Ibáñez", "admin", "marta@lacolmena.example"), 2017: ("pablo", "Pablo Gómez", "socio", "pablo@correo.example"),
                    2033: ("rocio", "Rocío Vera", "socio", "rocio@correo.example"), 2041: ("julieta", "Julieta Sosa", "socio", "julieta@correo.example")}


@app.get("/lab/23-3/")
def l233():
    return pagina("23-3", "Coworking La Colmena", "#f9a825", '''<div class="card"><p>Hola, Julieta. Tu plan: <b>Escritorio flexible</b>.</p><p><a href="/lab/23-3/api/usuarios/2041">Ver mis datos</a> · <a href="/lab/23-3/recuperar">Recuperar clave</a> · <a href="/lab/23-3/ingresar">Ingresar como otra persona</a></p></div><div class="card"><p>¿Problemas con tu reserva? Escribile a Marta, la administradora.</p></div>''')


@app.get("/lab/23-3/api/usuarios/<int:n>")
def l233_usuario(n):
    u = USUARIOS_COLMENA.get(n)  # VULNERABLE: no compara el id pedido con el de la sesión
    if not u:
        return make_response({"error": "no existe"}, 404)
    return {"id": n, "usuario": u[0], "nombre": u[1], "rol": u[2], "correo": u[3],
            "token_recuperacion": firma("23-3")[:20] if u[2] == "admin" else None}  # además devuelve un dato que nunca debió salir


@app.route("/lab/23-3/recuperar", methods=["GET", "POST"])
def l233_recuperar():
    e, msg = colmena(), ""
    if R.method == "POST":
        if R.form.get("usuario") == "marta" and R.form.get("token") == firma("23-3")[:20] and R.form.get("clave"):
            e["clave_admin"], msg = R.form["clave"][:60], "Listo: la clave de marta se cambió."
        else:
            msg = "El token no es válido para ese usuario."
    return pagina("23-3", "Coworking La Colmena · Recuperar clave", "#f9a825", '''<div class="card"><form method="post"><p><input name="usuario" placeholder="Usuario" autocomplete="off"></p><p><input name="token" placeholder="Token que te llegó por correo" size="30" autocomplete="off"></p><p><input name="clave" placeholder="Clave nueva" autocomplete="off"></p><button>Cambiar clave</button></form>{% if msg %}<p class="nota">{{ msg }}</p>{% endif %}</div>''', msg=msg)


@app.route("/lab/23-3/ingresar", methods=["GET", "POST"])
def l233_ingresar():
    e, msg = colmena(), ""
    if R.method == "POST":
        if R.form.get("usuario") == "marta" and e["clave_admin"] and R.form.get("clave") == e["clave_admin"]:
            e["admin"] = True
            return redirect("/lab/23-3/admin")
        msg = "Usuario o clave incorrectos."
    return pagina("23-3", "Coworking La Colmena · Ingresar", "#f9a825", '''<div class="card"><form method="post"><p><input name="usuario" placeholder="Usuario" autocomplete="off"></p><p><input name="clave" type="password" placeholder="Clave"></p><button>Ingresar</button></form>{% if msg %}<p class="er">{{ msg }}</p>{% endif %}</div>''', msg=msg)


@app.get("/lab/23-3/admin")
def l233_admin():
    if not colmena()["admin"]:
        return redirect("/lab/23-3/ingresar")
    return pagina("23-3", "Coworking La Colmena · Administración", "#f9a825", '<div class="card"><h2>Panel de administración</h2><p>Socios: 4 · Facturación del mes: $3.180.000</p><p class="nota">Clave de la caja: {{ f }}</p></div>', f=flag("23-3"))
