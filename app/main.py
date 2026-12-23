"""NELUXLABS. Los laboratorios (rutas /lab/...) son vulnerables a propósito. El portal no."""
import base64, hashlib, hmac, json, os, re, secrets, sqlite3, time, unicodedata
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from flask import Flask, abort, g, make_response, redirect, render_template, request, session, url_for
from markupsafe import Markup
from .labs import CLASES, LABS

DATOS = os.environ.get("DATOS", "/datos")
ABIERTOS = {int(x) for x in re.findall(r"\d+", os.environ.get("LABS_ABIERTOS", "15,16,19"))}
AR = timezone(timedelta(hours=-3))


def clave_local():
    p = os.path.join(DATOS, "clave")
    if not os.path.exists(p):
        with open(p, "w") as f:
            f.write(secrets.token_hex(32))
    return open(p).read().strip()


CLAVE = clave_local()
app = Flask(__name__)
app.secret_key = CLAVE
app.config.update(MAX_CONTENT_LENGTH=64 * 1024, SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_NAME="neluxlabs")


def db():
    if "db" not in g:
        g.db = sqlite3.connect(os.path.join(DATOS, "progreso.db"))
        g.db.row_factory = sqlite3.Row
        g.db.execute("CREATE TABLE IF NOT EXISTS logros(alumno TEXT, lab TEXT, nombre TEXT, como TEXT, fecha TEXT, PRIMARY KEY(alumno, lab))")
        # veces: cuántas veces lo resolvió. rehaciendo: 1 si apretó "Volver a hacerlo" y todavía no lo terminó.
        hay = {c["name"] for c in g.db.execute("PRAGMA table_info(logros)")}
        for col, inicial in (("veces", 1), ("rehaciendo", 0)):
            if col not in hay:
                g.db.execute(f"ALTER TABLE logros ADD COLUMN {col} INTEGER NOT NULL DEFAULT {inicial}")
    return g.db


@app.teardown_appcontext
def cerrar(_):
    if "db" in g:
        g.pop("db").close()


def normal(t):
    t = unicodedata.normalize("NFKD", t).encode("ascii", "ignore").decode()
    return " ".join(t.lower().split())


def alumno_id():
    return normal(session["nombre"]) + "|" + normal(session.get("codigo", "")).replace(" ", "")


def firma(lab):
    """Cambia con el alumno y con cada intento: al volver a hacerlo, la flag anterior no sirve."""
    if "logros" not in g:
        g.logros = logros()
    h = g.logros.get(lab)
    intento = h["veces"] if h and h["rehaciendo"] else (h["veces"] - 1 if h else 0)
    return hmac.new(CLAVE.encode(), f"{alumno_id()}|{lab}{f'|{intento}' if intento else ''}".encode(), hashlib.sha256).hexdigest()


def flag(lab):
    return "NELUX{%s}" % firma(lab)[:16]


def token():
    return session.setdefault("csrf", secrets.token_hex(16))


def logros():
    return {r["lab"]: r for r in db().execute("SELECT * FROM logros WHERE alumno=?", (alumno_id(),))}


app.jinja_env.globals.update(LABS=LABS, token=token)


@app.before_request
def filtro():
    host = request.host.split(":")[0]
    if host not in ("localhost", "127.0.0.1", "neluxlabs.test"):
        abort(403)
    if request.endpoint in ("static", "inicio", "entrar", "ayuda"):
        return
    if not session.get("nombre"):
        return redirect(url_for("inicio"))
    m = re.match(r"^/(?:lab|desafio)/([\d]+-\d+)", request.path)
    if m and (m[1] not in LABS or LABS[m[1]]["clase"] not in ABIERTOS):
        abort(404)


@app.after_request
def sin_copias(r):
    # Sin esto, el botón Atrás del navegador muestra el progreso viejo.
    if request.endpoint != "static":
        r.headers["Cache-Control"] = "no-store"
    return r


@app.errorhandler(403)
@app.errorhandler(404)
def error(e):
    return render_template("error.html", codigo=e.code), e.code


def chequear():
    if not hmac.compare_digest(request.form.get("csrf", ""), session.get("csrf", "-")):
        abort(403)


# ------------------------------------------------------------------ portal
def previos():
    """Alumnos que ya resolvieron algo en esta máquina, para seguir con un clic."""
    return [dict(nombre=n, codigo=a.split("|")[1], total=t) for a, n, t in db().execute("SELECT alumno, MIN(nombre), COUNT(*) FROM logros GROUP BY alumno ORDER BY MAX(rowid) DESC LIMIT 6")]


@app.get("/")
def inicio():
    if not session.get("nombre"):
        return render_template("entrar.html", previos=previos())
    por_clase = {c: [(k, l) for k, l in LABS.items() if l["clase"] == c] if c in ABIERTOS else [] for c in CLASES}
    total = sum(len(v) for v in por_clase.values())
    hechos = {k: h for k, h in logros().items() if any(k == x for ls in por_clase.values() for x, _ in ls)}
    return render_template("inicio.html", clases=por_clase, hechos=hechos, total=total)


@app.post("/entrar")
def entrar():
    chequear()
    nombre = " ".join(request.form.get("nombre", "").split())[:60]
    if len(nombre) < 3 or not normal(nombre):
        return render_template("entrar.html", previos=previos(), error="Escribí tu nombre y apellido."), 400
    session["nombre"], session["codigo"] = nombre, request.form.get("codigo", "").strip()[:20]
    return redirect(url_for("inicio"))


@app.post("/salir")
def salir():
    chequear()
    session.clear()
    return redirect(url_for("inicio"))


@app.get("/ayuda")
def ayuda():
    nombre, _, puerto = request.host.partition(":")
    return render_template("ayuda.html", por_nombre=nombre == "neluxlabs.test", puerto=puerto or "8000")


def siguiente(lab, hechos):
    """El próximo laboratorio abierto sin resolver, empezando por el que viene después."""
    abiertos = [k for k, l in LABS.items() if l["clase"] in ABIERTOS]
    i = abiertos.index(lab)
    return next((k for k in abiertos[i + 1:] + abiertos[:i] if k not in hechos), None)


@app.route("/desafio/<lab>", methods=["GET", "POST"])
def desafio(lab):
    error, puesta, como, hechos = None, "", "", logros()
    hecho = hechos.get(lab)
    if request.method == "POST" and (not hecho or hecho["rehaciendo"]):
        chequear()
        puesta, como = request.form.get("flag", "").strip(), " ".join(request.form.get("como", "").split())[:600]
        if not hmac.compare_digest(puesta.encode(), flag(lab).encode()):
            error = "Esa flag no es la de este laboratorio. Fijate que esté completa, con NELUX{ } incluido."
            if hecho:
                error += " Si es la de la vez anterior, ya no sirve: conseguí la nueva."
        elif len(como) < 15:
            error = "La flag es correcta. Contá en una o dos frases cómo la conseguiste."
        else:
            if hecho:  # se conserva la fecha y el relato de la primera vez
                db().execute("UPDATE logros SET veces=veces+1, rehaciendo=0 WHERE alumno=? AND lab=?", (alumno_id(), lab))
            else:
                db().execute("INSERT INTO logros(alumno,lab,nombre,como,fecha) VALUES(?,?,?,?,?)", (alumno_id(), lab, session["nombre"], como, datetime.now(AR).strftime("%d/%m/%Y %H:%M")))
            db().commit()
            session["festejo"] = lab
            return redirect(url_for("desafio", lab=lab))
    resuelto = bool(hecho and not hecho["rehaciendo"])
    festejo = resuelto and session.get("festejo") == lab
    if festejo:
        session.pop("festejo")
    return render_template("desafio.html", id=lab, l=LABS[lab], hecho=hecho, resuelto=resuelto, festejo=festejo, sig=siguiente(lab, hechos), error=error, puesta=puesta, como=como)


@app.post("/desafio/<lab>/<accion>")
def rehacer(lab, accion):
    if accion not in ("rehacer", "cancelar"):
        abort(404)
    chequear()
    db().execute("UPDATE logros SET rehaciendo=? WHERE alumno=? AND lab=?", (int(accion == "rehacer"), alumno_id(), lab))
    db().commit()
    r = redirect(url_for("desafio", lab=lab))
    r.delete_cookie("fichar", path="/lab/15-2/")
    return r


@app.get("/lab/<lab>/reiniciar")
def reiniciar(lab):
    r = redirect(LABS[lab]["url"])
    r.delete_cookie("fichar", path="/lab/15-2/")
    return r


@app.get("/comprobante.pdf")
def comprobante():
    from .comprobante import armar
    hechos = logros()
    if not hechos:
        return redirect(url_for("inicio"))
    r = make_response(armar(session["nombre"], session.get("codigo", ""), hechos, datetime.now(AR)))
    r.headers["Content-Type"] = "application/pdf"
    r.headers["Content-Disposition"] = 'attachment; filename="NELUXLABS-%s.pdf"' % re.sub(r"[^a-z0-9]+", "-", normal(session["nombre"])).strip("-")
    return r


# ------------------------------------------------------------------ 15-1  IDOR
def facturas():
    f = {}
    for n, (cli, tot) in enumerate([("Bruno Paz", 18250), ("Carla Ríos", 9730), ("Ferretería El Tornillo", 84110), ("Diego Luna", 12480), ("Elsa Vera", 7990),
                                    ("Ana Sosa", 15320), ("Ana Sosa", 14870), ("Ana Sosa", 16040)], 1037):
        f[n] = dict(id=n, cliente=cli, total=tot, nota="")
    f[1039]["nota"] = "Nota interna: " + flag("15-1")
    return f


@app.get("/lab/15-1/")
def l151():
    return render_template("l151.html", id="15-1", lista=[x for x in facturas().values() if x["cliente"] == "Ana Sosa"])


@app.get("/lab/15-1/factura")
def l151f():
    f = facturas().get(request.args.get("id", type=int))
    # VULNERABLE: falta comprobar que la factura sea de quien la pide
    return render_template("l151f.html", id="15-1", f=f), 200 if f else 404


# ------------------------------------------------------------------ 15-2  cookie
@app.get("/lab/15-2/")
def l152():
    c, datos = request.cookies.get("fichar"), None
    try:
        datos = json.loads(base64.b64decode(c, validate=True)) if c else None
        datos = datos if isinstance(datos, dict) else None
    except ValueError:
        pass
    nueva = datos is None
    if nueva:
        datos = {"usuario": "ana", "rol": "empleado"}
    # VULNERABLE: el rol sale de una cookie que el navegador puede cambiar
    admin = datos.get("rol") == "admin"
    r = make_response(render_template("l152.html", id="15-2", d=datos, admin=admin, flag=flag("15-2") if admin else None))
    if nueva:
        r.set_cookie("fichar", base64.b64encode(json.dumps(datos).encode()).decode(), path="/lab/15-2/", samesite="Lax")
    return r


# ------------------------------------------------------------------ 16  XSS
PRODUCTOS = [("Yerba", 3200), ("Azúcar", 1450), ("Café", 6900), ("Fideos", 1100), ("Aceite", 4300), ("Galletitas", 1700)]


@app.get("/lab/16-1/")
def l161():
    q = request.args.get("q", "")
    r = make_response(render_template("l161.html", id="16-1", q=Markup(q), res=[p for p in PRODUCTOS if normal(q) in normal(p[0])]))  # VULNERABLE: sin escapar
    r.headers["X-XSS-Protection"] = "0"
    return r


@app.get("/lab/16-2/")
def l162():
    return render_template("l162.html", id="16-2")


class Activo(HTMLParser):
    """Mira si el texto trae algo que un navegador pueda ejecutar."""
    ok = False

    def handle_starttag(self, tag, attrs):
        if tag == "script" or any(k.startswith("on") or "javascript:" in re.sub(r"\s", "", (v or "").lower()) or k == "srcdoc" for k, v in attrs):
            self.ok = True


@app.post("/lab/<lab>/alerta")
def alerta(lab):
    if lab not in ("16-1", "16-2"):
        abort(404)
    p = Activo()
    p.feed(str((request.get_json(silent=True) or {}).get("entrada", ""))[:4000] + ">")
    return {"flag": flag(lab)} if p.ok else ({"error": "El alert() tiene que salir de lo que escribís en la página, no de la consola."}, 400)


# ------------------------------------------------------------------ 19  SQLi
LIBROS = [("El faro apagado", "M. Quiroga", 14500, "novela", 1), ("Tres inviernos", "L. Ferrer", 12900, "novela", 1), ("Cuentos del andén", "R. Paz", 9800, "cuentos", 1),
          ("La casa sin puertas", "S. Molina", 11200, "cuentos", 1), ("Redes desde cero", "P. Vidal", 21000, "tecnica", 1), ("Linux de bolsillo", "J. Arce", 18700, "tecnica", 1)]


def consultar(sql, con_usuarios=False):
    """Base nueva y en memoria para cada pedido: lo que se rompa, se arregla recargando."""
    c = sqlite3.connect(":memory:")
    c.execute("CREATE TABLE libros(titulo, autor, precio, categoria, publicado)")
    c.executemany("INSERT INTO libros VALUES(?,?,?,?,?)", LIBROS)
    if con_usuarios:
        c.execute("CREATE TABLE cuentas(usuario, clave)")
        c.executemany("INSERT INTO cuentas VALUES(?,?)", [("vendedor", "mostrador2026"), ("horacio", clave_dueno())])
    else:
        c.execute("INSERT INTO libros VALUES(?,?,?,?,0)", ("Borrador: " + flag("19-1"), "Sin publicar", 0, "tecnica"))
    c.commit()
    c.execute("PRAGMA query_only=ON")
    fin = time.monotonic() + 2
    c.set_progress_handler(lambda: time.monotonic() > fin, 10000)
    try:
        return c.execute(sql).fetchmany(100), None
    except (sqlite3.Error, sqlite3.Warning) as e:
        return [], str(e)
    finally:
        c.close()


def clave_dueno():
    return "PyC-" + firma("19-2")[-10:]


@app.get("/lab/19-1/")
def l191():
    cat, filas, err = request.args.get("categoria", ""), [], None
    # VULNERABLE: la categoría se pega dentro de la consulta
    sql = f"SELECT titulo, autor, precio FROM libros WHERE categoria = '{cat}' AND publicado = 1" if cat else "SELECT titulo, autor, precio FROM libros WHERE publicado = 1"
    filas, err = consultar(sql)
    return render_template("l191.html", id="19-1", filas=filas, err=err, sql=sql, cat=cat)


@app.route("/lab/19-2/", methods=["GET", "POST"])
def l192():
    q, mal, dentro = request.args.get("q", ""), False, False
    if request.method == "POST":
        dentro = request.form.get("usuario") == "horacio" and hmac.compare_digest(request.form.get("clave", "").encode(), clave_dueno().encode())
        mal = not dentro
    # VULNERABLE: el texto buscado se pega dentro de la consulta
    sql = f"SELECT titulo, autor, precio FROM libros WHERE publicado = 1 AND titulo LIKE '%{q}%'"
    filas, err = consultar(sql, True)
    return render_template("l192.html", id="19-2", filas=filas, err=err, q=q, mal=mal, flag=flag("19-2") if dentro else None)
