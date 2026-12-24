"""Informe final en PDF. Se habilita al resolver todos los laboratorios y ponerles criticidad."""
import math, os
from collections import Counter
from datetime import datetime
from fpdf import FPDF
from .. import cvss
from ..labs import LABS
from ..owasp import ENLACES, TOP10
from .datos import CAPTURAS, HALLAZGOS, ORDEN, riesgo

def lab_de(k):
    """Cómo se busca el laboratorio en NELUXLABS: C6 · La puerta sin cartel."""
    return f"C{LABS[k]['clase']} · {LABS[k]['nombre']}"


TERMINAL = {"8-1", "9-1", "9-2", "12-1"}  # su segunda imagen es la salida de una herramienta, no una página
from .explicar import EMPRESA, QUE_ES
from ..puntaje import de, maximo, pistas_de

AQUI = os.path.dirname(__file__)
ESTATICO = os.path.join(AQUI, "..", "static")
SITIO = "http://neluxlabs.test:8000"
TINTA, GRIS, SUAVE, LINEA, NOCHE, VERDE, NEON, PAPEL = (22, 32, 27), (92, 105, 98), (244, 247, 245), (214, 222, 217), (4, 20, 11), (10, 122, 66), (57, 255, 126), (255, 255, 255)
COLOR = {"Baja": (47, 143, 78), "Media": (224, 164, 0), "Alta": (226, 98, 20), "Crítica": (190, 30, 45)}
CLARO = {"Baja": (225, 242, 230), "Media": (253, 243, 209), "Alta": (253, 230, 214), "Crítica": (250, 220, 223)}
SOBRE = {"Baja": PAPEL, "Media": TINTA, "Alta": PAPEL, "Crítica": PAPEL}
IZQ, ANCHO, FIN = 18, 174, 275


def ordenar(hechos):
    """Del más grave al menos grave."""
    def peso(k):
        h = HALLAZGOS[k]
        return -ORDEN.index(riesgo(h)), -cvss.puntaje(cvss.leer(h["vector"])), [int(x) for x in k.split("-")]
    return sorted((k for k in hechos if k in HALLAZGOS), key=peso)


class Informe(FPDF):
    def __init__(self, nombre, codigo, hechos, ahora, paginas=None, res=None):
        super().__init__()
        self.res = res
        self.nombre, self.codigo, self.hechos, self.ahora = nombre, codigo, hechos, ahora
        self.paginas, self.nuevas = paginas or {}, {}
        self.ids = ordenar(hechos)
        self.num = {k: f"NL-{i:02d}" for i, k in enumerate(self.ids, 1)}
        self.set_auto_page_break(False)
        self.set_margins(IZQ, 28, IZQ)
        self.c_margin = 0
        for f, s, a in (("S", "", "sans"), ("S", "B", "sansb"), ("M", "", "mono")):
            self.add_font(f, s, os.path.join(AQUI, a + ".ttf"))
        self.add_font("N", "", os.path.join(ESTATICO, "PS2P.ttf"))
        self.set_title("Informe de pentest web - NELUXLABS")
        self.set_author("NELUXLABS")
        self.set_lang("es-AR")
        self.seccion, self.tapa = "", True

    # ------------------------------------------------------------ piezas
    def limpio(self, t, f="s"):
        t = t.replace("→", ">").replace("≥", ">=")
        return "".join(c if c == "\n" or ord(c) in self.fonts[f].cmap else "?" for c in t)

    def letra(self, tam, color=TINTA, b="", f="S"):
        self.set_font(f, b, tam)
        self.set_text_color(*color)

    def alto(self, t, w, tam, lh, b="", f="S"):
        self.set_font(f, b, tam)
        return self.multi_cell(w, lh, self.limpio(t, f.lower()), dry_run=True, output="HEIGHT", align="L", wrapmode="CHAR" if f == "M" else "WORD")

    def texto(self, t, x=IZQ, w=ANCHO, tam=9.6, lh=5, color=TINTA, b="", f="S", link=""):
        self.letra(tam, color, b, f)
        self.set_x(x)
        self.multi_cell(w, lh, self.limpio(t, f.lower()), align="L", new_x="LEFT", new_y="NEXT", link=link, wrapmode="CHAR" if f == "M" else "WORD")

    def corto(self, t, x, y, tam=9, color=TINTA, b="", f="S", w=0, align="L", h=5, link=""):
        self.letra(tam, color, b, f)
        self.set_xy(x, y)
        self.cell(w or self.get_string_width(self.limpio(t, f.lower())) + 2, h, self.limpio(t, f.lower()), align=align, link=link)

    def caja(self, x, y, w, h, fondo=None, borde=None, r=2.0):
        if fondo:
            self.set_fill_color(*fondo)
        if borde:
            self.set_draw_color(*borde)
            self.set_line_width(.25)
        self.rect(x, y, w, h, style="DF" if fondo and borde else "F" if fondo else "D", round_corners=r > 0, corner_radius=r)

    def raya(self, y, x=IZQ, w=ANCHO, color=LINEA, g=.25):
        self.set_draw_color(*color)
        self.set_line_width(g)
        self.line(x, y, x + w, y)

    def chapa(self, nivel, x, y, w=20, h=5.6, tam=8.4):
        self.caja(x, y, w, h, COLOR[nivel], r=1.3)
        self.corto(nivel, x, y, tam, SOBRE[nivel], "B", w=w, h=h, align="C")

    def anillo(self, cx, cy, r1, r2, a1, a2, color, borde=PAPEL):
        """Porción de anillo entre dos ángulos, en grados."""
        n = max(2, int(abs(a2 - a1) / 3))
        ang = [math.radians(a1 + (a2 - a1) * i / n) for i in range(n + 1)]
        self.set_fill_color(*color)
        self.set_draw_color(*borde)
        self.set_line_width(.5)
        self.polygon([(cx + r1 * math.cos(a), cy - r1 * math.sin(a)) for a in ang] + [(cx + r2 * math.cos(a), cy - r2 * math.sin(a)) for a in reversed(ang)], style="DF")

    def medidor(self, nivel, cx, cy, r, fondo=PAPEL):
        for i, n in enumerate(ORDEN):
            self.anillo(cx, cy, r, r * .58, 180 - 45 * i, 135 - 45 * i, COLOR[n] if n == nivel else CLARO[n], fondo)
        a = math.radians(157.5 - 45 * ORDEN.index(nivel))
        self.set_fill_color(*TINTA)
        g = r * .07
        self.polygon([(cx + r * .86 * math.cos(a), cy - r * .86 * math.sin(a)), (cx + g * math.sin(a), cy + g * math.cos(a)), (cx - g * math.sin(a), cy - g * math.cos(a))], style="F")
        self.ellipse(cx - g * 1.5, cy - g * 1.5, g * 3, g * 3, style="F")

    def lugar(self, alto):
        """Si lo que sigue no entra antes del pie, pasa a la hoja siguiente."""
        if self.get_y() + alto > FIN:
            self.add_page()

    def rotulo(self, t, x=IZQ, espacio=1.5):
        self.letra(7.8, VERDE, "B")
        self.set_x(x)
        self.set_char_spacing(.5)
        self.cell(0, 5, self.limpio(t.upper()), new_x="LEFT", new_y="NEXT")
        self.set_char_spacing(0)
        self.ln(espacio - 1.5)

    def sub(self, t):
        self.ln(4.5)
        self.texto(t, tam=12.5, lh=6.5, b="B")
        self.ln(1.2)

    def lista(self, items, x=IZQ, w=ANCHO, tam=9.6, lh=5, sep=1.4):
        for t in items:
            self.lugar(self.alto(t, w - 5, tam, lh) + sep)
            y = self.get_y()
            self.set_fill_color(*VERDE)
            self.rect(x + .6, y + lh / 2 - .8, 1.6, 1.6, "F")
            self.texto(t, x + 5, w - 5, tam, lh)
            self.ln(sep)

    # ------------------------------------------------------------ páginas
    def header(self):
        if self.tapa:
            return
        self.letra(7, VERDE, f="N")
        self.set_xy(IZQ, 11)
        self.cell(40, 4, "NELUXLABS")
        self.corto(self.seccion, IZQ + 60, 10.6, 8, GRIS, w=ANCHO - 60, align="R")
        self.raya(17.5)
        self.set_y(25)

    def footer(self):
        if self.page_no() == 1:
            return
        self.raya(283)
        self.corto(self.limpio(f"Informe de práctica · {self.nombre}"), IZQ, 285, 7.6, GRIS)
        self.corto(str(self.page_no()), IZQ + ANCHO - 20, 285, 8, TINTA, "B", w=20, align="R")

    def marcar(self, clave, titulo, nivel=0):
        self.nuevas[clave] = self.page_no()
        self.start_section(self.limpio(titulo), level=nivel)

    def capitulo(self, n, titulo, bajada=""):
        self.seccion = titulo
        self.add_page()
        self.marcar(f"c{n}", f"{n}. {titulo}")
        self.corto(f"{n:02d}", IZQ, 26, 11, VERDE, f="N", h=8)
        self.set_y(36)
        self.texto(titulo, tam=23, lh=10.5, b="B")
        if bajada:
            self.ln(1.5)
            self.texto(bajada, tam=10.8, lh=5.7, color=GRIS, w=150)
        self.ln(4)

    def lugar(self, h, seguir=""):
        if self.get_y() + h > FIN:
            self.add_page()
            if seguir:
                self.texto(seguir, tam=8.4, color=GRIS)
                self.ln(2)

    # ------------------------------------------------------------ portada
    def portada(self):
        self.add_page()
        self.image(os.path.join(AQUI, "portada.jpg"), 0, 0, 210, 297)
        logo = os.path.join(ESTATICO, "logo.png")
        if os.path.exists(logo):
            self.image(logo, IZQ, 92, 110, 40, keep_aspect_ratio=True)
        else:
            self.letra(37, NEON, f="N")
            self.set_xy(IZQ - 1, 108)
            self.cell(0, 14, "NELUXLABS")
        self.set_fill_color(*NEON)
        self.rect(IZQ, 137, 22, 1.4, "F")
        self.set_y(147)
        self.texto("Informe de\npentest web", tam=35, lh=14.5, color=PAPEL, b="B")
        self.ln(3)
        self.texto("Evaluación de seguridad en modalidad caja negra", tam=13, lh=7, color=(178, 206, 189))
        y = 212
        fechas = self.ventana()
        for i, (a, b) in enumerate((("REALIZADO POR", self.nombre), ("PERÍODO", fechas), ("SITIO EVALUADO", SITIO.replace("http://", "")), ("EMITIDO", f"{self.ahora:%d/%m/%Y}"))):
            x, yy = IZQ + (i % 2) * 92, y + (i // 2) * 17
            self.corto(a, x, yy, 7.4, (120, 214, 156), "B")
            self.letra(11.5, PAPEL)
            t = self.limpio(b)
            while self.get_string_width(t) > 84:
                t = t[:-2].rstrip() + "…"
            self.set_xy(x, yy + 5)
            self.cell(84, 6, t)
        c = Counter(riesgo(HALLAZGOS[k]) for k in self.ids)
        x, total = IZQ, len(self.ids)
        for n in reversed(ORDEN):
            w = ANCHO * c[n] / total
            if w:
                self.set_fill_color(*COLOR[n])
                self.rect(x, 256, w - .8, 3, "F")
                x += w
        self.corto(f"{total} hallazgos", IZQ, 262, 9.5, PAPEL, "B")
        self.corto(" · ".join(f"{c[n]} {n.lower() if c[n] == 1 else {'Baja': 'bajas', 'Media': 'medias', 'Alta': 'altas', 'Crítica': 'críticas'}[n]}" for n in reversed(ORDEN) if c[n]), IZQ + 40, 262, 9.5, (178, 206, 189), w=ANCHO - 40, align="R")
        self.corto("Ejercicio de práctica. Las empresas y sus datos son ficticios.", IZQ, 280, 8, (120, 150, 132))
        self.corto(f"Código {self.codigo}" if self.codigo else "", IZQ + 100, 280, 8, (120, 150, 132), w=ANCHO - 100, align="R")

    def ventana(self):
        f = [datetime.strptime(self.hechos[k]["fecha"], "%d/%m/%Y %H:%M") for k in self.ids]
        a, b = f"{min(f):%d/%m/%Y}", f"{max(f):%d/%m/%Y}"
        return a if a == b else f"{a} al {b}"

    def contenido(self):
        self.tapa, self.seccion = False, "Contenido"
        self.add_page()
        self.texto("Contenido", tam=23, lh=10.5, b="B")
        self.ln(6)
        ir = lambda c: self.add_link(page=self.paginas.get(c, 1)) if self.paginas else ""
        for n, (t, d) in enumerate(zip(CAPITULOS, BAJADAS), 1):
            y = self.get_y()
            self.raya(y)
            self.corto(f"{n:02d}", IZQ, y + 7, 10, VERDE, f="N", h=7)
            self.corto(t, IZQ + 20, y + 5.5, 13, TINTA, "B", h=6.5, link=ir(f"c{n}"))
            self.corto(d, IZQ + 20, y + 13, 9.4, GRIS)
            self.corto(str(self.paginas.get(f"c{n}", "")), IZQ + ANCHO - 20, y + 7, 13, TINTA, "B", w=20, align="R", h=7)
            self.set_y(y + 24)
        self.raya(self.get_y())
        self.seccion = "Índice de hallazgos"
        self.add_page()
        self.texto("Índice de hallazgos", tam=23, lh=10.5, b="B")
        self.ln(5)
        self.corto("Cada hallazgo indica el laboratorio de NELUXLABS donde se practica: C6 es la clase 6.", IZQ, self.get_y(), 8.6, GRIS)
        self.ln(8)
        paso = 10.5
        for k in self.ids:
            if self.get_y() + paso > FIN:
                self.raya(self.get_y())
                self.add_page()
            h, y = HALLAZGOS[k], self.get_y()
            self.raya(y)
            self.corto(self.num[k], IZQ, y + 1.2, 8, GRIS, f="M", h=5)
            self.corto(h["titulo"], IZQ + 16, y + 1, 9.8, h=5, link=ir(k))
            self.corto(lab_de(k), IZQ + 16, y + 5.4, 8.2, VERDE, h=4.4, link=ir(k))
            self.chapa(riesgo(h), IZQ + 134, y + (paso - 4.8) / 2, 18, 4.8, 7.6)
            self.corto(str(self.paginas.get(k, "")), IZQ + ANCHO - 14, y, 9.8, TINTA, "B", w=14, align="R", h=paso)
            self.set_y(y + paso)
        self.raya(self.get_y())

    # ------------------------------------------------------------ 1
    def introduccion(self):
        total = len(self.ids)
        self.capitulo(1, CAPITULOS[0], "Qué se evaluó, cómo y con qué reglas.")
        self.texto(f"Entre las fechas indicadas en este documento, {self.nombre} realizó un pentest web sobre NELUXLABS, disponible en {SITIO}. La plataforma reúne {total} aplicaciones de empresas ficticias, cada una con una debilidad real. Este informe describe las vulnerabilidades encontradas, su riesgo y la forma de corregirlas.")
        self.sub("Objetivo")
        self.texto("Dar la información necesaria para detectar y corregir las debilidades antes de que alguien las aproveche, y así proteger la confidencialidad, la integridad y la disponibilidad de los datos.")
        self.sub("Modalidad: caja negra (black box)")
        y = self.get_y() + 1
        self.caja(IZQ, y, ANCHO, 27, SUAVE)
        self.set_y(y + 6)
        self.texto("Se simula a un atacante externo, ajeno a la empresa. El único dato de partida es la dirección del sitio: no se cuenta con código fuente, diagramas ni credenciales internas. Cuando una aplicación requiere una cuenta, se usa la de un usuario común, sin permisos especiales.", IZQ + 7, ANCHO - 14, 10, 5.2)
        self.set_y(y + 29)
        self.sub("Alcance")
        filas = [("Dentro del alcance", f"{SITIO}/lab/ y todo lo que cuelga de esa dirección ({total} aplicaciones)."),
                 ("Fuera del alcance", "El portal de NELUXLABS, el equipo donde corre, la red local y las instalaciones de otras personas."),
                 ("Período", self.ventana()), ("Realizado por", self.nombre + (f" (código {self.codigo})" if self.codigo else ""))] + ([("Puntaje", f"{self.res['puntos']} de {self.res['maximo']} · Pistas usadas {self.res['pistas']}/{self.res['pistas_total']}")] if self.res else [])
        self.filas(filas)
        self.sub("Metodología")
        self.texto("Se siguieron las fases de un pentest y se clasificó cada hallazgo con OWASP Top 10:2025 y CWE.")
        self.ln(3)
        y, w = self.get_y(), (ANCHO - 12) / 5
        for i, (a, b) in enumerate((("Reconocimiento", "Tecnologías, rutas y archivos públicos"), ("Exploración", "Recorrido y prueba de cada función"), ("Análisis", "Entradas, controles y respuestas"), ("Explotación", "Demostración con el menor impacto"), ("Informe", "Riesgo, evidencia y corrección"))):
            x = IZQ + i * (w + 3)
            self.caja(x, y, w, 27, None, LINEA)
            self.corto(str(i + 1), x + 3, y + 3, 9, VERDE, f="N")
            self.corto(a, x + 3, y + 9, 8.8, TINTA, "B")
            self.set_y(y + 14.5)
            self.texto(b, x + 3, w - 5, 7.7, 3.8, GRIS)
        self.add_page()
        self.texto("Reglas de la prueba", tam=12.5, lh=6.5, b="B")
        self.ln(2)
        self.lista(["Las pruebas se hacen solo dentro del alcance acordado.", "No se realizan ataques que interrumpan el servicio ni que destruyan información.", "Cada vulnerabilidad se demuestra con el mínimo acceso necesario y no se usa para avanzar sobre otros sistemas.",
                    "Una vulnerabilidad crítica se informa apenas se confirma, sin esperar la entrega de este documento.", "La información obtenida no se comparte con terceros. En las capturas, los datos reservados están tapados."])
        self.sub("Consideraciones")
        self.lista(["En un trabajo real este documento es confidencial: contiene el detalle necesario para repetir cada ataque.", "Un pentest es una foto de un momento. Un atacante con más tiempo o recursos podría encontrar otras vulnerabilidades, y los cambios posteriores pueden agregar nuevas.",
                    "Este informe es un ejercicio de práctica. El estado del sitio es real, pero las empresas, las personas y los datos son ficticios."])
        self.sub("Cómo leer este informe")
        self.filas([("Dirección", "Resumen ejecutivo (capítulo 2)."), ("Equipo técnico", "Detalle de cada hallazgo, con su prueba y su corrección (capítulo 5)."), ("Quien hizo la prueba", "Comparación de sus propias conclusiones con las de referencia (capítulo 6).")])

    def filas(self, filas, w1=42, tam=9.4):
        for a, b in filas:
            h = max(self.alto(b, ANCHO - w1 - 2, tam, 4.9), 4.9) + 4
            y = self.get_y()
            self.raya(y)
            self.corto(a, IZQ, y + 2, tam, TINTA, "B")
            self.set_y(y + 2)
            self.texto(b, IZQ + w1, ANCHO - w1 - 2, tam, 4.9)
            self.set_y(y + h)
        self.raya(self.get_y())

    # ------------------------------------------------------------ 2
    def ejecutivo(self):
        ids, H = self.ids, HALLAZGOS
        c = Counter(riesgo(H[k]) for k in ids)
        peor = next(n for n in reversed(ORDEN) if c[n])
        graves = c["Crítica"] + c["Alta"]
        self.capitulo(2, CAPITULOS[1], "Lo que hay que saber, sin tecnicismos.")
        y = self.get_y()
        self.caja(IZQ, y, ANCHO, 42, NOCHE, r=3)
        self.medidor(peor, IZQ + 31, y + 30, 21, NOCHE)
        self.set_fill_color(*PAPEL)
        a = math.radians(157.5 - 45 * ORDEN.index(peor))
        self.polygon([(IZQ + 31 + 18 * math.cos(a), y + 30 - 18 * math.sin(a)), (IZQ + 31 + 1.5 * math.sin(a), y + 30 + 1.5 * math.cos(a)), (IZQ + 31 - 1.5 * math.sin(a), y + 30 - 1.5 * math.cos(a))], style="F")
        self.ellipse(IZQ + 28.8, y + 27.8, 4.4, 4.4, style="F")
        self.corto("NIVEL DE RIESGO GENERAL", IZQ + 66, y + 7, 7.6, (120, 214, 156), "B")
        self.corto({"Crítica": "Crítico", "Alta": "Alto", "Media": "Medio", "Baja": "Bajo"}[peor], IZQ + 66, y + 12, 23, PAPEL, "B", h=10)
        self.set_y(y + 25)
        self.texto(f"{graves} de los {len(ids)} hallazgos son altos o críticos. La mayoría se explota desde internet, sin cuenta y con herramientas gratuitas.", IZQ + 66, 100, 9.8, 5, (205, 224, 213))
        self.set_y(y + 45)
        self.sub("Qué podría pasar")
        for t, d, ks in (("Tomar el control de un servidor", "Cuatro aplicaciones ejecutan instrucciones que escribe el visitante. Desde ahí se puede leer, modificar o borrar todo.", "17-2 21-1 21-3 23-1"),
                         ("Robar datos de clientes y contraseñas", "Hay facturas, pedidos, fichas y respaldos que se leen sin tener permiso.", "6-1 6-2 7-1 8-1 8-2 9-1 9-2 10-1 12-1 15-1 18-2 18-4 19-1 19-2 20-2 20-3 19-3"),
                         ("Perder dinero en cada venta", "Los precios, cantidades y cupones se pueden alterar antes de confirmar una compra.", "11-1 15-4 18-1 22-2"),
                         ("Actuar en nombre de otra persona", "Se puede entrar a cuentas ajenas, volverse administrador o engañar a un usuario para que haga algo sin saberlo.", "10-2 13-1 14-1 14-2 15-2 15-3 16-1 16-2 17-1 20-1 23-2 23-3")):
            ks = [k for k in ks.split() if k in ids]
            y = self.get_y()
            self.raya(y)
            self.corto(str(len(ks)), IZQ, y + 3.4, 19, COLOR[max((riesgo(H[k]) for k in ks), key=ORDEN.index)], "B", w=16, h=9)
            self.corto(t, IZQ + 20, y + 3, 10.8, TINTA, "B")
            self.set_y(y + 8.4)
            self.texto(d, IZQ + 20, ANCHO - 22, 9.4, 4.8, GRIS)
            self.set_y(max(self.get_y(), y + 14) + 3)
        self.raya(self.get_y())
        self.ln(1.5)
        self.texto("El número indica cuántos hallazgos permiten cada situación. El color corresponde al más grave.", tam=8, lh=4.2, color=GRIS)
        self.sub("Qué se recomienda")
        self.texto(f"Empezar por {'los ' + str(c['Crítica']) + ' hallazgos críticos' if c['Crítica'] > 1 else 'el hallazgo más grave'}, de inmediato. Después, corregir las causas que se repiten: con pocas decisiones generales, como validar los datos y comprobar los permisos en el servidor, se resuelve la mayor parte de la lista. Cada hallazgo incluye su recomendación.")

        self.add_page()
        self.texto("Estadísticas", tam=17, lh=8, b="B")
        self.ln(4)
        y, cx, cy = self.get_y(), IZQ + 30, self.get_y() + 38
        self.rotulo("Hallazgos por criticidad")
        ang = 90
        for n in reversed(ORDEN):
            if c[n]:
                a2 = ang - 360 * c[n] / len(ids)
                self.anillo(cx, cy, 26, 16, ang, a2, COLOR[n])
                ang = a2
        self.corto(str(len(ids)), cx - 15, cy - 7, 22, TINTA, "B", w=30, h=9, align="C")
        self.corto("hallazgos", cx - 15, cy + 2, 8, GRIS, w=30, align="C", h=4)
        m = max(c.values())
        for i, n in enumerate(reversed(ORDEN)):
            yy = y + 16 + i * 12
            self.corto(n, IZQ + 72, yy, 10, TINTA, "B")
            self.caja(IZQ + 92, yy, max(1.2, 62 * c[n] / m), 5.4, COLOR[n], r=.8)
            self.corto(f"{c[n]}", IZQ + 94 + 62 * c[n] / m, yy, 10, TINTA, "B")
            self.corto(f"{100 * c[n] / len(ids):.0f} %", IZQ + 101 + 62 * c[n] / m, yy, 8.6, GRIS)
        self.set_y(y + 74)
        self.rotulo("Hallazgos por categoría de OWASP Top 10:2025")
        self.ln(1)
        cat = Counter(LABS[k]["owasp"].split()[0] for k in ids)
        nombres = {x[0]: x[2] for x in TOP10}
        m = max(cat.values())
        for cod in [x[0] for x in TOP10]:
            if cod.startswith("LLM") and not cat[cod]:
                continue
            yy = self.get_y()
            self.corto(cod.split(":")[0], IZQ, yy, 8.2, GRIS, f="M")
            self.corto(nombres[cod], IZQ + 14, yy, 9.2)
            if cat[cod]:
                self.caja(IZQ + 92, yy + .4, 66 * cat[cod] / m, 4.4, VERDE, r=.8)
            self.corto(str(cat[cod]), IZQ + 93.5 + 66 * cat[cod] / m, yy, 9.2, TINTA, "B")
            self.set_y(yy + 6.6)
        self.ln(5)
        self.rotulo("Qué necesita el atacante")
        self.ln(1)
        V = [cvss.leer(H[k]["vector"]) for k in ids]
        for t, n in (("Nada: ni cuenta ni ayuda", sum(v["PR"] == "N" and v["UI"] == "N" for v in V)), ("Una cuenta de usuario común", sum(v["PR"] != "N" for v in V)), ("Que la víctima haga algo", sum(v["PR"] == "N" and v["UI"] == "R" for v in V))):
            yy = self.get_y()
            self.corto(t, IZQ, yy, 9.2)
            if n:
                self.caja(IZQ + 92, yy + .4, 66 * n / len(ids), 4.4, VERDE, r=.8)
            self.corto(f"{n} de {len(ids)}", IZQ + 93.5 + 66 * n / len(ids), yy, 9.2, TINTA, "B")
            self.set_y(yy + 6.6)

    # ------------------------------------------------------------ 3
    def metodo(self):
        self.capitulo(3, CAPITULOS[2], "La base es el puntaje CVSS. Después se piensa qué tan probable es el ataque.")
        self.sub("El puntaje: CVSS 3.1")
        self.texto("CVSS es un estándar que mide de 0 a 10 la gravedad de una falla. Las primeras preguntas miran cómo se explota, y las últimas tres, el impacto: qué pasa con la confidencialidad, la integridad y la disponibilidad.")
        self.ln(3)
        y, w, h = self.get_y(), (ANCHO - 9) / 4, 19
        for i, (k, m) in enumerate(cvss.METRICAS.items()):
            x, yy = IZQ + (i % 4) * (w + 3), y + (i // 4) * (h + 3)
            self.caja(x, yy, w, h, SUAVE)
            self.corto(k, x + 3, yy + 2.5, 8.6, VERDE, f="M")
            self.corto(m[0], x + 10, yy + 2.5, 8.4, TINTA, "B")
            self.set_y(yy + 8.4)
            self.texto(m[1], x + 3, w - 5, 7.8, 3.9, GRIS)
        self.set_y(y + 2 * h + 7)
        w, yy = (ANCHO - 6) / 4, self.get_y()
        for i, n in enumerate(ORDEN):
            x = IZQ + i * (w + 2)
            self.caja(x, yy, w, 12, COLOR[n], r=1.5)
            self.corto(n, x, yy + 1.4, 10, SOBRE[n], "B", w=w, align="C")
            self.corto(dict((e[0], e[2]) for e in cvss.ESCALA)[n], x, yy + 6.2, 8.4, SOBRE[n], w=w, align="C", h=4.4)
        self.set_y(yy + 13)
        self.sub("La probabilidad del ataque")
        self.texto("El puntaje dice qué tan grave es la falla, pero no cuántas chances hay de que alguien la use en este caso. Por eso, además del CVSS, cada hallazgo se piensa desde la probabilidad:")
        self.ln(3)
        y, w = self.get_y(), (ANCHO - 6) / 3
        for i, (n, t) in enumerate((("Alta", "Es fácil de encontrar y de explotar, se puede automatizar y no depende de nadie más."), ("Media", "Exige algo de conocimiento, o que se dé alguna condición."), ("Baja", "Depende de varias condiciones, de un buen momento o de sumar otro engaño."))):
            x = IZQ + i * (w + 3)
            self.caja(x, y, w, 27, None, LINEA)
            self.corto(n, x + 4, y + 3.5, 10.6, TINTA, "B")
            self.set_y(y + 9.6)
            self.texto(t, x + 4, w - 8, 8.6, 4.4, GRIS)
        self.set_y(y + 29)
        self.sub("Cómo se define la criticidad")
        self.texto("La criticidad es la que da el CVSS. Cuando el puntaje queda cerca del límite con otro nivel, la probabilidad puede moverla un nivel, y el hallazgo explica el motivo. Dos ejemplos de este informe:")
        self.ln(3)
        for t, x0, n0, pr, n1 in (("Acceso a facturas de otros clientes", "6.5", "Media", "Alta", "Alta"), ("Redirección abierta", "4.7", "Media", "Baja", "Baja")):
            y = self.get_y()
            self.caja(IZQ, y, ANCHO, 16, SUAVE)
            self.corto(t, IZQ + 5, y, 9.6, TINTA, "B", h=16)
            for a, xx in (("CVSS", 74), ("PROBABILIDAD", 112), ("CRITICIDAD", 147)):
                self.corto(a, IZQ + xx, y + 2, 6.6, GRIS, "B", h=4)
            self.corto(x0, IZQ + 74, y + 7.2, 10.4, TINTA, "B", h=5.6)
            self.chapa(n0, IZQ + 83, y + 7.2, 18)
            self.corto(pr, IZQ + 112, y + 7.2, 10.4, TINTA, "B", h=5.6)
            self.chapa(n1, IZQ + 147, y + 7.2, 20)
            self.set_y(y + 18.5)

    # ------------------------------------------------------------ 4
    def tabla(self):
        self.capitulo(4, CAPITULOS[3], "Ordenadas de mayor a menor criticidad.")

        def cabeza():
            y = self.get_y()
            for t, x, w, a in (("ID", 0, 14, "L"), ("VULNERABILIDAD", 15, 80, "L"), ("CVSS", 106, 12, "C"), ("PROBABILIDAD", 121, 22, "C"), ("CRITICIDAD", 145, 20, "C"), ("PÁG.", 164, 10, "R")):
                self.corto(t, IZQ + x, y, 7, GRIS, "B", w=w, align=a)
            self.set_y(y + 6)
            self.raya(self.get_y(), color=TINTA, g=.4)
        cabeza()
        for k in self.ids:
            h = HALLAZGOS[k]
            if self.get_y() + 9 > FIN:
                self.add_page()
                cabeza()
            y = self.get_y()
            ir = self.add_link(page=self.paginas[k]) if self.paginas else ""
            self.corto(self.num[k], IZQ, y, 8, GRIS, f="M", h=9)
            self.corto(h["titulo"], IZQ + 15, y + 1, 9.2, TINTA, "B", h=4, link=ir)
            self.corto(h["sitio"], IZQ + 15, y + 4.8, 7.6, GRIS, h=3.4)
            self.corto(h["prob"], IZQ + 121, y, 9, w=22, align="C", h=9)
            self.corto(f"{cvss.puntaje(cvss.leer(h['vector'])):.1f}", IZQ + 106, y, 9.4, TINTA, "B", w=12, align="C", h=9)
            self.chapa(riesgo(h), IZQ + 146, y + 1.8, 18, 5.4, 8)
            self.corto(str(self.paginas.get(k, "")), IZQ + 164, y, 8.6, GRIS, w=10, align="R", h=9)
            self.set_y(y + 9)
            self.raya(self.get_y())

    # ------------------------------------------------------------ 6
    def hallazgo(self, k, fig):
        h, l, r = HALLAZGOS[k], LABS[k], riesgo(HALLAZGOS[k])
        v = cvss.leer(h["vector"])
        pts = cvss.puntaje(v)
        self.seccion = f"{self.num[k]} · {h['titulo']}"
        self.add_page()
        if "c5" not in self.nuevas:
            self.marcar("c5", "5. " + CAPITULOS[4])
        self.marcar(k, f"{self.num[k]} {h['titulo']}", 1)
        # encabezado
        self.set_font("S", "B", 16)
        ht = self.alto(h["titulo"], 116, 16, 7.4, "B")
        alto, y = max(37, ht + 23), 24
        self.caja(IZQ, y, ANCHO, alto, CLARO[r], r=3)
        self.corto(f"{self.num[k]}", IZQ + 7, y + 6, 8.6, GRIS, f="M")
        self.set_y(y + 11.5)
        self.texto(h["titulo"], IZQ + 7, 116, 16, 7.4, b="B")
        yy = y + alto - 9.5
        self.chapa(r, IZQ + 7, yy, 19)
        self.corto("Modalidad: caja negra", IZQ + 29, yy, 8.8, GRIS, h=5.6)
        self.medidor(r, IZQ + 149, y + alto / 2 + 7, 18, CLARO[r])
        self.set_y(y + alto + 4)
        # ficha
        yy, w = self.get_y(), ANCHO / 4
        for i, (a, b) in enumerate((("CVSS 3.1", f"{pts:.1f} ({cvss.nivel(pts)})"), ("PROBABILIDAD DEL ATAQUE", h["prob"]), ("CRITICIDAD", r), ("DEBILIDAD", h["cwe"]))):
            self.corto(a, IZQ + i * w, yy, 6.8, GRIS, "B", h=4)
            self.corto(b, IZQ + i * w, yy + 4.2, 10, TINTA, "B", link=f"https://cwe.mitre.org/data/definitions/{h['cwe'][4:]}.html" if i == 3 else "")
        self.set_y(yy + 11.5)
        self.raya(self.get_y())
        self.ln(2.4)
        self.corto("Host afectado", IZQ, self.get_y(), 8.6, GRIS)
        self.set_y(self.get_y())
        self.texto(f"{SITIO}{h['donde']}" if h["donde"].startswith("/") else h["donde"], IZQ + 26, ANCHO - 26, 8.6, 5, f="M")
        self.corto("Laboratorio", IZQ, self.get_y(), 8.6, GRIS)
        self.corto(lab_de(k), IZQ + 26, self.get_y(), 9)
        self.ln(5)
        self.corto("Aplicación", IZQ, self.get_y(), 8.6, GRIS)
        self.corto(h["sitio"], IZQ + 26, self.get_y(), 9)
        self.ln(5)
        self.corto("Categoría", IZQ, self.get_y(), 8.6, GRIS)
        self.corto(l["owasp"], IZQ + 26, self.get_y(), 9, link=ENLACES.get(l["owasp"].split()[0], ""))
        self.ln(6.5)
        self.raya(self.get_y())
        for t, d in (("Qué es", QUE_ES[k]), ("Cómo se explotó", h["desc"]), ("Impacto técnico", h["riesgo"]), ("Impacto para la empresa", EMPRESA[k])):
            self.ln(5)
            self.lugar(6 + self.alto(d, ANCHO, 10.4, 5.6))
            self.rotulo(t)
            self.texto(d, tam=10.4, lh=5.6)
        self.ln(5)
        movio = "" if r == cvss.nivel(pts) else f", y la probabilidad {h['prob'].lower()} la mueve un nivel"
        final = f"El puntaje {pts:.1f} corresponde a {cvss.nivel(pts).lower()}{movio}: la criticidad final es {r.lower()}."
        self.lugar(25 + self.alto(h["vector"], ANCHO, 7.8, 4.4, f="M") + self.alto(h["calculo"], ANCHO, 10.4, 5.6) + self.alto(final, ANCHO, 10.4, 5.6, "B"))
        self.rotulo(f"Por qué la criticidad es {r.lower()}")
        self.ln(.6)
        yy, w = self.get_y(), (ANCHO - 7) / 8
        for i, (c, m) in enumerate(cvss.METRICAS.items()):
            x = IZQ + i * (w + 1)
            op = next(o for o in m[2] if o[0] == v[c])
            fuerte = (c in "CIA" and v[c] == "H") or (c == "S" and v[c] == "C")
            self.caja(x, yy, w, 13.5, NOCHE if fuerte else SUAVE, r=1.3)
            self.corto(c, x, yy + 1.4, 7.2, NEON if fuerte else GRIS, f="M", w=w, align="C", h=4)
            self.corto(op[1], x, yy + 6, 8.6, PAPEL if fuerte else TINTA, "B", w=w, align="C")
        self.set_y(yy + 15)
        self.texto(h["vector"], tam=7.8, lh=4.4, color=GRIS, f="M")
        self.ln(1.6)
        self.texto(h["calculo"], tam=10.4, lh=5.6)
        self.ln(1.6)
        self.texto(final, tam=10.4, lh=5.6, b="B")
        self.ln(5)
        self.lugar(6 + self.alto(l["corregir"], ANCHO, 10.4, 5.6))
        self.rotulo("Recomendación")
        self.texto(l["corregir"], tam=10.4, lh=5.6)
        if l["noalcanza"]:
            self.ln(1.6)
            self.lugar(12)
            self.texto("No es suficiente:", b="B", tam=10)
            self.lista([t.replace("es lo que vas a ver en el próximo laboratorio", "lo que queda puede volver a formar la misma ruta") for t in l["noalcanza"]], tam=10, lh=5.2, sep=.9)
        # evidencia: sigue en la misma hoja si queda lugar para empezarla
        self.ln(6)
        self.lugar(70)
        self.rotulo("Prueba de concepto")
        self.ln(.5)
        for i, t in enumerate(h["poc"], 1):
            y = self.get_y()
            self.caja(IZQ, y, 5, 5, VERDE, r=1)
            self.corto(str(i), IZQ, y, 8.4, PAPEL, "B", w=5, align="C")
            self.texto(t, IZQ + 8, ANCHO - 8)
            self.ln(1.2)
        self.ln(1.5)
        if h["carga"]:
            hp = self.alto(h["carga"], ANCHO - 10, 7.8, 4.2, f="M") + 6
            y = self.get_y()
            self.caja(IZQ, y, ANCHO, hp, NOCHE, r=2)
            self.set_y(y + 3)
            self.texto(h["carga"], IZQ + 5, ANCHO - 10, 7.8, 4.2, (205, 238, 217), f="M")
            self.set_y(y + hp + 4)
        http, pantalla = CAPTURAS[k]
        self.lugar(ANCHO * self.prop(k + "-http.png") + 2 + self.alto(http, ANCHO, 9.4, 4.8) + 10)
        self.imagen(k + "-http.png", ANCHO, f"Figura {fig}A. Pedido y respuesta.", http)
        como = self.limpio(self.hechos[k]["como"])
        if pantalla:
            prop = self.prop(k + ".jpg")
            # la pantalla y la comparación van juntas: achica la captura o pasan las dos a la hoja siguiente
            resto = self.alto(pantalla, ANCHO, 9.4, 4.8) + 21 + self.alto(como, ANCHO - 12, 9, 4.7) + 48
            w = min(150, (FIN + 5 - self.get_y() - resto) / prop)
            if w < 92:
                self.add_page()
                w = min(165, (FIN + 5 - self.get_y() - resto) / prop)
            self.imagen(k + ".jpg", w, f"Figura {fig}B. {h['captura']}", pantalla, "" if k in TERMINAL else f"neluxlabs.test:8000/lab/{k}/")
        self.contraste(k, como, self.alto(como, ANCHO - 12, 9, 4.7) + 53)

    def prop(self, archivo):
        from PIL import Image
        with Image.open(os.path.join(AQUI, "evidencia", archivo)) as im:
            return im.height / im.width

    def imagen(self, archivo, w, titulo, explica, barra=""):
        """Captura, con su título y su explicación debajo."""
        x, y, alto = IZQ + (ANCHO - w) / 2, self.get_y(), w * self.prop(archivo)
        if barra:
            self.caja(x, y, w, alto + 6.5, (228, 234, 231), LINEA, r=1.6)
            for i in range(3):
                self.set_fill_color(168, 180, 173)
                self.ellipse(x + 3 + i * 3.2, y + 2.3, 1.9, 1.9, style="F")
            self.corto(barra, x + 14, y + .8, 7, GRIS, f="M")
            y += 6.5
        self.image(os.path.join(AQUI, "evidencia", archivo), x + .3 * bool(barra), y, w - .6 * bool(barra))
        self.set_y(y + alto + 2)
        self.texto(titulo, tam=8.6, lh=4.6, b="B")
        self.texto(explica, tam=9.4, lh=4.8)
        self.ln(5)

    def contraste(self, k, como, alto):
        """Lo que puso el alumno al lado de la referencia."""
        h, a = HALLAZGOS[k], self.hechos[k]
        if self.get_y() + alto > FIN + 5:
            self.add_page()
        y = self.get_y()
        hc = self.alto(como, ANCHO - 12, 9, 4.7)
        total = hc + 53
        self.caja(IZQ, y, ANCHO, total, None, VERDE, r=2.4)
        self.set_y(y + 4)
        self.rotulo("Tu informe frente al de referencia", IZQ + 6)
        self.corto("Cómo lo contaste", IZQ + 6, self.get_y(), 8, GRIS)
        self.ln(5)
        self.texto(como, IZQ + 6, ANCHO - 12, 9, 4.7)
        n = pistas_de(a)
        self.corto(f"Pistas usadas: {n}/{len(LABS[k]['pistas'])} · {de(k, a)} de {maximo(k)} puntos" + (f" (incluye {a['bono']} por tu evaluación)" if "bono" in a.keys() and a["bono"] else ""), IZQ + 6, self.get_y() + 1, 8.6, VERDE, "B")
        self.ln(7.4)
        y = self.get_y()
        va, vr = cvss.leer(a["vector"]), cvss.leer(h["vector"])
        pa, pr = cvss.puntaje(va), cvss.puntaje(vr)
        x = [IZQ + 6, IZQ + 40, IZQ + 74, IZQ + 108]
        for t, xx in (("CVSS", x[1]), ("PROBABILIDAD", x[2]), ("CRITICIDAD", x[3])):
            self.corto(t, xx, y, 6.8, GRIS, "B", h=4)
        for i, (n, p, q, c) in enumerate((("Tu evaluación", pa, a["probabilidad"], a["criticidad"]), ("Referencia", pr, h["prob"], riesgo(h)))):
            yy = y + 5.5 + i * 7.4
            self.raya(yy, IZQ + 6, 128)
            self.corto(n, x[0], yy, 9, TINTA, "B", h=7.4)
            self.corto(f"{p:.1f}", x[1], yy, 9.6, h=7.4)
            self.corto(q, x[2], yy, 9.6, h=7.4)
            self.chapa(c, x[3], yy + 1, 19, 5.4, 8)
        dif = [f"{m[0]} ({c})" for c, m in cvss.METRICAS.items() if va.get(c) != vr.get(c)]
        coincide = a["criticidad"] == riesgo(h)
        self.caja(IZQ + 138, y, 30, 20, CLARO["Baja"] if coincide else SUAVE, r=2)
        self.corto("Coincide" if coincide else comparar(a["criticidad"], riesgo(h))[0], IZQ + 138, y + 5, 10, TINTA, "B", w=30, align="C")
        self.corto("la criticidad" if coincide else comparar(a["criticidad"], riesgo(h))[1], IZQ + 138, y + 10, 8, GRIS, w=30, align="C")
        self.set_y(y + 22)
        t = "Elegiste las mismas ocho métricas que la referencia." if not dif else "Para repasar en el cálculo: " + ", ".join(dif) + "."
        self.texto(t, IZQ + 6, ANCHO - 12, 8.6, 4.4, GRIS)

    # ------------------------------------------------------------ 7
    def comparacion(self):
        self.capitulo(6, CAPITULOS[5], "No hay una única respuesta correcta. Una diferencia que podés justificar también es un buen análisis.")
        d = {k: ORDEN.index(self.hechos[k]["criticidad"]) - ORDEN.index(riesgo(HALLAZGOS[k])) for k in self.ids}
        p = {k: (cvss.puntaje(cvss.leer(self.hechos[k]["vector"])), cvss.puntaje(cvss.leer(HALLAZGOS[k]["vector"]))) for k in self.ids}
        n = len(self.ids)
        y, w = self.get_y(), (ANCHO - 9) / 4
        medio = sum(abs(a - b) for a, b in p.values()) / n
        for i, (a, b) in enumerate(((f"{sum(x == 0 for x in d.values())} de {n}", "criticidades iguales"), (str(sum(x > 0 for x in d.values())), "más altas que la referencia"), (str(sum(x < 0 for x in d.values())), "más bajas que la referencia"), (f"{medio:.1f}", "puntos de diferencia media en CVSS"))):
            x = IZQ + i * (w + 3)
            self.caja(x, y, w, 23, SUAVE)
            self.corto(a, x + 4, y + 4, 16, TINTA, "B", h=7)
            self.set_y(y + 12.4)
            self.texto(b, x + 4, w - 7, 7.9, 3.9, GRIS)
        self.set_y(y + 29)
        self.rotulo("Puntaje CVSS, hallazgo por hallazgo")
        x0, wx = IZQ + 86, 48

        def cabeza():
            y = self.get_y()
            self.set_fill_color(*TINTA)
            self.ellipse(IZQ, y + 1.3, 2.4, 2.4, style="F")
            self.corto("Referencia", IZQ + 3, y, 8)
            self.set_draw_color(*VERDE)
            self.set_line_width(.6)
            self.ellipse(IZQ + 23, y + 1.3, 2.4, 2.4, style="D")
            self.corto("Tu puntaje", IZQ + 26, y, 8)
            for v in (0, 5, 10):
                self.corto(str(v), x0 + wx * v / 10 - 4, y, 7.4, GRIS, w=8, align="C")
            self.corto("Tuya", IZQ + 140, y, 7.6, GRIS, "B", w=16, align="C")
            self.corto("Referencia", IZQ + 158, y, 7.6, GRIS, "B", w=16, align="C")
            self.set_y(y + 5.6)
        cabeza()
        for k in self.ids:
            if self.get_y() + 6.2 > FIN:
                self.add_page()
                cabeza()
            y = self.get_y()
            self.raya(y)
            self.corto(self.num[k], IZQ, y, 7.2, GRIS, f="M", h=6.1)
            t = HALLAZGOS[k]["titulo"]
            self.letra(8)
            while self.get_string_width(t) > 68:
                t = t[:-2].rstrip() + "…"
            self.corto(t, IZQ + 13, y, 8, h=6.1)
            a, b = p[k]
            xa, xb, ym = x0 + wx * a / 10, x0 + wx * b / 10, y + 3.05
            self.set_draw_color(*LINEA)
            self.set_line_width(.2)
            self.line(x0, ym, x0 + wx, ym)
            self.set_draw_color(*VERDE)
            self.set_line_width(.7)
            self.line(xa, ym, xb, ym)
            self.set_fill_color(*TINTA)
            self.ellipse(xb - 1.1, ym - 1.1, 2.2, 2.2, style="F")
            self.set_line_width(.6)
            self.ellipse(xa - 1.5, ym - 1.5, 3, 3, style="D")
            self.chapa(self.hechos[k]["criticidad"], IZQ + 140, y + .8, 16, 4.6, 7.2)
            self.chapa(riesgo(HALLAZGOS[k]), IZQ + 158, y + .8, 16, 4.6, 7.2)
            self.set_y(y + 6.1)
        self.raya(self.get_y())
        # métricas que más se apartaron
        self.lugar(60)
        fallas = Counter(c for k in self.ids for c in cvss.METRICAS if cvss.leer(self.hechos[k]["vector"]).get(c) != cvss.leer(HALLAZGOS[k]["vector"])[c])
        self.sub("Qué conviene repasar")
        if not fallas:
            self.texto("Las ocho métricas coinciden con la referencia en todos los hallazgos.")
            return
        self.texto("Métricas en las que tu elección se apartó más veces de la referencia:")
        self.ln(2)
        for c, v in fallas.most_common(4):
            y = self.get_y()
            self.corto(c, IZQ, y, 8.4, VERDE, f="M")
            self.corto(cvss.METRICAS[c][0], IZQ + 10, y, 9.2, TINTA, "B")
            self.corto(cvss.METRICAS[c][1], IZQ + 58, y, 8.6, GRIS)
            self.corto(f"{v} de {n}", IZQ + 150, y, 9.2, TINTA, "B", w=24, align="R")
            self.set_y(y + 6.4)

    # ------------------------------------------------------------ 8
    def conclusiones(self):
        c = Counter(riesgo(HALLAZGOS[k]) for k in self.ids)
        cat = Counter(LABS[k]["owasp"].split()[0] for k in self.ids).most_common(2)
        nombres = {x[0]: x[2].lower() for x in TOP10}
        self.capitulo(7, CAPITULOS[6])
        self.texto(f"Se confirmaron {len(self.ids)} vulnerabilidades, {c['Crítica']} de ellas críticas y {c['Alta']} altas. Todas se demostraron con evidencia y se pueden reproducir con los pasos indicados.", tam=10.6, lh=5.7)
        self.ln(3)
        if len(cat) == 2:
            self.texto(f"Las categorías con más hallazgos son {nombres.get(cat[0][0], cat[0][0])} ({cat[0][1]}) y {nombres.get(cat[1][0], cat[1][0])} ({cat[1][1]}). Tienen un origen en común: la aplicación confía en datos que controla el usuario.", tam=10.6, lh=5.7)
            self.ln(3)
        self.texto("La corrección no exige rehacer los sistemas. La mayoría de los casos se resuelve con cambios puntuales, y conviene acompañarlos con revisiones periódicas para que no vuelvan a aparecer.", tam=10.6, lh=5.7)
        self.sub("Próximos pasos")
        self.lista(["Corregir de inmediato los hallazgos críticos.", "Cambiar todas las claves que quedaron expuestas durante la prueba.", "Seguir con los demás, en orden de criticidad.", "Repetir la prueba de cada hallazgo después de corregirlo."], tam=10.2, lh=5.4)
        self.ln(8)
        y = self.get_y()
        self.caja(IZQ, y, ANCHO, 46, NOCHE, r=3)
        self.letra(13, NEON, f="N")
        self.set_xy(IZQ + 9, y + 9)
        self.cell(60, 6, "NELUXLABS")
        self.set_y(y + 20)
        self.texto(f"{self.nombre} completó los {len(self.ids)} laboratorios y documentó cada hallazgo.", IZQ + 9, ANCHO - 18, 12, 6.4, PAPEL, "B")
        self.set_y(y + 35)
        self.texto(f"Período: {self.ventana()} · Informe emitido el {self.ahora:%d/%m/%Y}", IZQ + 9, ANCHO - 18, 9, 5, (178, 206, 189))

    def todo(self):
        self.portada()
        self.contenido()
        self.introduccion()
        self.ejecutivo()
        self.metodo()
        self.tabla()
        for i, k in enumerate(self.ids, 1):
            self.hallazgo(k, i)
        self.comparacion()
        self.conclusiones()
        return self


CAPITULOS = ["Introducción", "Resumen ejecutivo", "Cómo se evalúa el riesgo", "Vulnerabilidades encontradas", "Detalle de vulnerabilidades", "Tu evaluación frente a la de referencia", "Conclusiones"]
BAJADAS = ["Objetivo, modalidad, alcance, reglas y metodología", "Nivel de riesgo, consecuencias posibles y estadísticas", "Puntaje CVSS 3.1 y probabilidad del ataque", "Tabla general, de mayor a menor criticidad", "Qué es, cómo se explotó, impacto, criticidad, recomendación y evidencia", "Tus puntajes y criticidades, comparados uno por uno", "Cierre y próximos pasos"]


def comparar(tuya, ref):
    n = ORDEN.index(tuya) - ORDEN.index(ref)
    return ("Un nivel" if abs(n) == 1 else f"{abs(n)} niveles", "más alta" if n > 0 else "más baja")


def armar(nombre, codigo, hechos, ahora, res=None):
    """Se arma dos veces: la primera solo para saber en qué página cae cada cosa. res: puntaje y pistas totales."""
    return bytes(Informe(nombre, codigo, hechos, ahora, Informe(nombre, codigo, hechos, ahora, res=res).todo().nuevas, res=res).todo().output())
