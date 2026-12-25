"""NELUXLABS. Los laboratorios (rutas /lab/...) son vulnerables a propósito. El portal no."""
import base64, hashlib, hmac, json, os, re, secrets, sqlite3, time, unicodedata
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from flask import Flask, abort, g, make_response, redirect, render_template, request, session, url_for
from markupsafe import Markup
from .labs import CLASES, LABS
from . import cvss
from .puntaje import BONO_CRITICIDAD, BONO_CVSS, CERCA, DESCUENTO, ESPERA, PUNTOS, bono, de, maximo, puntaje, resumen as resumen_de
from .owasp import ENLACES, TOP10, categoria

DATOS = os.environ.get("DATOS", "/datos")
EN_ORDEN = os.environ.get("EN_ORDEN", "si").lower() not in ("no", "0", "false")
ABIERTOS = {int(x) for x in re.findall(r"\d+", os.environ.get("LABS_ABIERTOS") or ",".join(map(str, CLASES)))}
ESTADO = {}  # lo que cambia dentro de cada laboratorio, por alumno; no se guarda en disco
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
        # pistas: cuántas había abierto al resolverlo por primera vez (es lo que cuenta para el puntaje)
        for col, tipo in (("veces", "INTEGER NOT NULL DEFAULT 1"), ("rehaciendo", "INTEGER NOT NULL DEFAULT 0"), ("vector", "TEXT NOT NULL DEFAULT ''"), ("probabilidad", "TEXT NOT NULL DEFAULT ''"), ("criticidad", "TEXT NOT NULL DEFAULT ''"), ("pistas", "INTEGER NOT NULL DEFAULT 0"), ("bono", "INTEGER NOT NULL DEFAULT 0")):
            if col not in hay:
                g.db.execute(f"ALTER TABLE logros ADD COLUMN {col} {tipo}")
        # desde: cuándo abrió el laboratorio por primera vez. usadas: cuántas pistas abrió.
        g.db.execute("CREATE TABLE IF NOT EXISTS pistas(alumno TEXT, lab TEXT, desde REAL NOT NULL, usadas INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(alumno, lab))")
    return g.db


# ------------------------------------------------------------------ pistas y puntaje
def estado_pistas(lab, crear=False):
    """Cuántas pistas abrió el alumno, cuántas ya se pueden abrir y cuántos segundos faltan para la siguiente."""
    fila = db().execute("SELECT desde, usadas FROM pistas WHERE alumno=? AND lab=?", (alumno_id(), lab)).fetchone()
    if not fila:
        if not crear:
            return dict(usadas=0, listas=0, faltan=None, total=len(LABS[lab]["pistas"]))
        db().execute("INSERT INTO pistas(alumno, lab, desde) VALUES(?,?,?)", (alumno_id(), lab, time.time()))
        db().commit()
        fila = {"desde": time.time(), "usadas": 0}
    total, paso = len(LABS[lab]["pistas"]), ESPERA[LABS[lab]["nivel"]] * 60
    pasado = time.time() - fila["desde"]
    listas = min(total, int(pasado // paso))
    faltan = None if listas >= total else int(paso * (listas + 1) - pasado) + 1
    return dict(usadas=fila["usadas"], listas=listas, faltan=faltan, total=total)


def resumen(hechos):
    """Puntaje y pistas de todos los laboratorios abiertos, para el inicio y los PDF."""
    return resumen_de(hechos, [k for k, l in LABS.items() if l["clase"] in ABIERTOS])


app.jinja_env.globals.update(puntaje=puntaje, de=de, maximo=maximo, ESPERA=ESPERA, DESCUENTO=DESCUENTO, PUNTOS=PUNTOS, BONO_CRITICIDAD=BONO_CRITICIDAD, BONO_CVSS=BONO_CVSS, CERCA=CERCA)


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


app.jinja_env.globals.update(LABS=LABS, token=token, categoria=categoria, enlace_owasp=lambda t: ENLACES.get(t.split()[0]))


@app.before_request
def filtro():
    host = request.host.split(":")[0]
    if host not in ("localhost", "127.0.0.1", "neluxlabs.test"):
        abort(403)
    if request.endpoint in ("static", "inicio", "entrar", "ayuda"):
        return
    # Los de recon se recorren con herramientas como dirsearch o katana, que no llevan la sesión
    # WPScan, Nuclei, git-dumper y ffuf tampoco: por eso los laboratorios 9-1, 9-2 y 10-1 se abren sin sesión.
    # El 12-1 también: lo usa la "empleada" simulada, que no tiene sesión.
    ep = request.endpoint or ""
    libre = {"l61": 6, "l62": 6, "l72": 7}.get(ep) or next((c for p, c in (("l91", 9), ("l92", 9), ("l101", 10), ("l121", 12)) if ep.startswith(p)), None)
    if not session.get("nombre") and libre not in ABIERTOS:
        return redirect(url_for("inicio"))
    m = re.match(r"^/(?:lab|desafio)/([\d]+-\d+)", request.path)
    if m and (m[1] not in LABS or LABS[m[1]]["clase"] not in ABIERTOS):
        abort(404)
    # Los laboratorios se abren de a uno: el siguiente aparece al completar el anterior
    if m and EN_ORDEN and session.get("nombre"):
        hechos = logros()
        if m[1] not in disponibles(hechos):
            falta = pendiente(hechos)
            return render_template("bloqueado.html", l=LABS[m[1]], falta=falta, lf=LABS[falta], sin_flag=falta not in hechos), 403


@app.after_request
def sin_copias(r):
    # Sin esto, el botón Atrás del navegador muestra el progreso viejo.
    if request.endpoint != "static":
        r.headers["Cache-Control"] = "no-store"
        anotar_flag(r)
    return r


FLAG_RE = re.compile(r"NELUX\{[0-9a-f]{16}\}")
TEXTO = ("text/", "application/json", "application/javascript", "application/xml", "application/x-php")


def anotar_flag(r):
    """Si una respuesta de un laboratorio le entrega su flag al alumno, se anota en su sesión.
    Llega de muchas formas: en la página, en una API, en un archivo, en una cabecera o en una cookie.
    Con eso, el laboratorio ofrece copiarla y la consigna la trae cargada."""
    m = re.match(r"^/lab/(\d+-\d+)/", request.path)
    if not m or m[1] not in LABS or not session.get("nombre"):
        return
    partes = [f"{k}: {v}" for k, v in r.headers.items()]
    if not r.direct_passthrough and (r.mimetype or "").startswith(TEXTO) and (r.content_length or 0) < 2_000_000:
        partes.append(r.get_data(as_text=True))
    if not FLAG_RE.search("\n".join(partes)):
        return
    f = flag(m[1])
    if f in "\n".join(partes) and session.get("vistas", {}).get(m[1]) != f:
        session["vistas"] = {**session.get("vistas", {}), m[1]: f}


def flag_vista(lab):
    """La flag que el alumno ya consiguió en el laboratorio y todavía sirve (cambia al volver a hacerlo)."""
    f = session.get("vistas", {}).get(lab)
    return f if f and f == flag(lab) else None


@app.errorhandler(403)
@app.errorhandler(404)
def error(e):
    # Si el error pasa dentro de un laboratorio, se ofrece volver a ese laboratorio y no solo al inicio.
    m = re.match(r"/(?:lab|desafio)/(\d+-\d+)", request.path)
    lab = m.group(1) if m and m.group(1) in LABS and LABS[m.group(1)]["clase"] in ABIERTOS else None
    return render_template("error.html", codigo=e.code, lab=lab, l=LABS.get(lab)), e.code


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
    return render_template("inicio.html", clases=por_clase, hechos=hechos, total=total, res=resumen(hechos), abiertos=disponibles(hechos), ahora=pendiente(hechos))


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


def en_orden():
    return [k for k, l in LABS.items() if l["clase"] in ABIERTOS]


def completo(k, hechos):
    """Completo: con la flag cargada y la criticidad puesta. Volver a hacerlo no lo vuelve a cerrar."""
    return k in hechos and bool(hechos[k]["criticidad"])


def pendiente(hechos):
    """El primer laboratorio sin completar: es el que toca ahora."""
    return next((k for k in en_orden() if not completo(k, hechos)), None)


def disponibles(hechos):
    """Todos hasta el que toca ahora, más los que ya se resolvieron (por si el orden cambió)."""
    orden, p = en_orden(), pendiente(hechos)
    if not EN_ORDEN:
        return set(orden)
    hasta = orden[:orden.index(p) + 1] if p else orden
    return set(hasta) | set(hechos)


def siguiente(lab, hechos):
    """El próximo laboratorio abierto sin resolver, empezando por el que viene después."""
    abiertos = [k for k, l in LABS.items() if l["clase"] in ABIERTOS]
    i = abiertos.index(lab)
    return next((k for k in abiertos[i + 1:] + abiertos[:i] if k not in hechos), None)


@app.get("/top10")
def top10():
    hechos, filas = logros(), []
    for codigo, ingles, nombre, url in TOP10:
        suyos = [(k, l) for k, l in LABS.items() if l["owasp"].startswith(codigo) and l["clase"] in ABIERTOS]
        filas.append(dict(codigo=codigo, ingles=ingles, nombre=nombre, url=url, hechos=[x for x in suyos if x[0] in hechos], faltan=sum(k not in hechos for k, _ in suyos)))
    return render_template("top10.html", filas=filas)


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
        elif (ev := evaluacion(None, request.form))["puntos"] is None or ev["prob"] not in cvss.PROBABILIDADES or ev["crit"] not in cvss.CRITICIDADES:
            error = "La flag es correcta. Falta la criticidad: elegí una opción en cada fila, la probabilidad y la criticidad."
        else:
            crit = (cvss.vector(ev["v"]), ev["prob"], ev["crit"])
            usadas = estado_pistas(lab)["usadas"]
            if hecho:  # se conserva la fecha y el relato de la primera vez
                db().execute("UPDATE logros SET veces=veces+1, rehaciendo=0, vector=?, probabilidad=?, criticidad=? WHERE alumno=? AND lab=?", (*crit, alumno_id(), lab))
            else:
                db().execute("INSERT INTO logros(alumno,lab,nombre,como,fecha,vector,probabilidad,criticidad,pistas,bono) VALUES(?,?,?,?,?,?,?,?,?,?)", (alumno_id(), lab, session["nombre"], como, datetime.now(AR).strftime("%d/%m/%Y %H:%M"), *crit, usadas, bono(lab, crit[0], crit[2])))
            db().commit()
            session["festejo"] = lab
            return redirect(url_for("desafio", lab=lab))
    resuelto = bool(hecho and not hecho["rehaciendo"])
    cargada = False
    if request.method == "GET" and not resuelto and (vista := flag_vista(lab)):
        puesta, cargada = vista, True
    ps = estado_pistas(lab, crear=not resuelto)  # el reloj de las pistas arranca la primera vez que se abre
    festejo = resuelto and session.get("festejo") == lab
    if festejo:
        session.pop("festejo")
    return render_template("desafio.html", id=lab, l=LABS[lab], hecho=hecho, resuelto=resuelto, festejo=festejo, sig=siguiente(lab, hechos) if completo(lab, hechos) or not EN_ORDEN else None, fin=pendiente(hechos) is None, error=error, puesta=puesta, cargada=cargada, como=como, ps=ps, **evaluacion(hecho, request.form if request.method == "POST" else None))


@app.get("/flag/<lab>")
def flag_encontrada(lab):
    """Para el aviso del laboratorio: ¿ya apareció tu flag en alguna respuesta?"""
    if lab not in LABS or not session.get("nombre"):
        return {"flag": None}
    h = logros().get(lab)
    return {"flag": flag_vista(lab), "resuelto": bool(h and not h["rehaciendo"])}


def evaluacion(hecho, form=None):
    """Lo que necesita la calculadora para mostrarse."""
    v = {k: form.get(k, "") for k in cvss.METRICAS} if form else cvss.leer(hecho["vector"]) if hecho else {}
    completo = all(v.get(k) in [o[0] for o in m[2]] for k, m in cvss.METRICAS.items())
    p = cvss.puntaje(v) if completo else None
    return dict(M=cvss.METRICAS, escala=cvss.ESCALA, v=v, puntos=p, nivel=cvss.nivel(p) if completo else "", ingles=cvss.INGLES,
                prob=form.get("probabilidad", "") if form else hecho["probabilidad"] if hecho else "", crit=form.get("criticidad", "") if form else hecho["criticidad"] if hecho else "")


@app.post("/desafio/<lab>/pista")
def pista(lab):
    """Abre la siguiente pista, si ya pasó el tiempo. Queda registrada y resta puntaje."""
    chequear()
    hecho = logros().get(lab)
    ps = estado_pistas(lab, crear=True)
    if not (hecho and not hecho["rehaciendo"]) and ps["usadas"] < ps["listas"]:
        db().execute("UPDATE pistas SET usadas=usadas+1 WHERE alumno=? AND lab=?", (alumno_id(), lab))
        db().commit()
    return redirect(url_for("desafio", lab=lab) + "#pistas")


@app.post("/desafio/<lab>/criticidad")
def criticidad(lab):
    chequear()
    hechos = logros()
    hecho = hechos.get(lab)
    if not hecho or hecho["rehaciendo"]:
        abort(404)
    e, f = evaluacion(hecho, request.form), request.form
    if e["puntos"] is None or f.get("probabilidad") not in cvss.PROBABILIDADES or f.get("criticidad") not in cvss.CRITICIDADES:
        return render_template("desafio.html", id=lab, l=LABS[lab], hecho=hecho, resuelto=True, festejo=False, sig=None, fin=False, falta="Falta completar algo: elegí una opción en cada fila, la probabilidad y la criticidad.", **e), 400
    db().execute("UPDATE logros SET vector=?, probabilidad=?, criticidad=? WHERE alumno=? AND lab=?", (cvss.vector(e["v"]), f["probabilidad"], f["criticidad"], alumno_id(), lab))
    db().commit()
    return redirect(url_for("desafio", lab=lab) + "#criticidad")


def limpiar(lab, r):
    """Deja el laboratorio como al principio."""
    ESTADO.pop((alumno_id(), lab), None)
    for c in ("fichar", "pase", "prefs", "idioma", "vip", "club"):
        r.delete_cookie(c, path=LABS[lab]["url"])
    return r


@app.post("/desafio/<lab>/<accion>")
def rehacer(lab, accion):
    if accion not in ("rehacer", "cancelar"):
        abort(404)
    chequear()
    db().execute("UPDATE logros SET rehaciendo=? WHERE alumno=? AND lab=?", (int(accion == "rehacer"), alumno_id(), lab))
    db().commit()
    return limpiar(lab, redirect(url_for("desafio", lab=lab)))


@app.get("/lab/<lab>/reiniciar")
def reiniciar(lab):
    return limpiar(lab, redirect(LABS[lab]["url"]))


def para_informe():
    """Qué falta para el informe final: los laboratorios de las 24 clases, resueltos y con su criticidad. La 25 es extra."""
    hechos = logros()
    piden = [k for k, l in LABS.items() if l["clase"] <= 24]
    return dict(total=len(piden), sin_resolver=sum(k not in hechos for k in piden), sin_criticidad=[k for k in piden if k in hechos and not hechos[k]["criticidad"]])


def informe_listo():
    f = para_informe()
    return not f["sin_resolver"] and not f["sin_criticidad"]


app.jinja_env.globals.update(para_informe=para_informe, informe_listo=informe_listo)


@app.get("/informe.pdf")
def informe():
    from .informe.armar import armar
    if not informe_listo():
        return redirect(url_for("inicio") + "#informe")
    return pdf(armar(session["nombre"], session.get("codigo", ""), {k: h for k, h in logros().items() if h["criticidad"]}, datetime.now(AR), resumen(logros())), "Informe-pentest-NELUXLABS")


def pdf(datos, nombre):
    r = make_response(datos)
    r.headers["Content-Type"] = "application/pdf"
    # ?ver=1: se abre en el visor del navegador en lugar de descargarse
    r.headers["Content-Disposition"] = '%s; filename="%s-%s.pdf"' % ("inline" if request.args.get("ver") else "attachment", nombre, re.sub(r"[^a-z0-9]+", "-", normal(session["nombre"])).strip("-"))
    return r


@app.get("/comprobante.pdf")
def comprobante():
    from .comprobante import armar
    hechos = logros()
    if not hechos:
        return redirect(url_for("inicio"))
    return pdf(armar(session["nombre"], session.get("codigo", ""), hechos, datetime.now(AR), resumen(hechos), de, maximo), "NELUXLABS")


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
    if lab not in ("16-1", "16-2", "17-1"):
        abort(404)
    p = Activo()
    entrada = " ".join(t for _, t in laboratorios.mensajes()) if lab == "17-1" else str((request.get_json(silent=True) or {}).get("entrada", ""))[:4000]
    p.feed(entrada + ">")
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


from . import laboratorios  # noqa: E402  (al final: usa lo que se define arriba)
