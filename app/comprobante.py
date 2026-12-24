import os
from fpdf import FPDF
from . import cvss
from .labs import LABS
S = os.path.join(os.path.dirname(__file__), "static")
COLOR = {"Ninguna": (154, 167, 184), "Baja": (126, 224, 160), "Media": (255, 215, 94), "Alta": (255, 157, 77), "Crítica": (255, 92, 108)}


def armar(nombre, codigo, hechos, ahora, res=None, puntaje=None, maximo=None):
    p = FPDF()
    p.set_auto_page_break(True, 18)
    p.add_font("N", "", os.path.join(S, "PS2P.ttf"))
    p.add_font("V", "", os.path.join(S, "VT323-Regular.ttf"))
    p.add_page()
    p.set_title("NELUXLABS - " + nombre)
    ok = lambda t: "".join(c for c in t if ord(c) in p.fonts["v"].cmap)
    orden = sorted((k for k in hechos if k in LABS), key=lambda k: [int(x) for x in k.split("-")])

    def linea(t, tam, color, alto=6):
        p.set_x(15)
        p.set_font("V", "", tam)
        p.set_text_color(*color)
        p.multi_cell(180, alto, ok(t), new_x="LMARGIN", new_y="NEXT")

    def etiqueta(t, x, y, ancho):
        p.set_fill_color(*COLOR[t])
        p.set_text_color(4, 20, 11)
        p.set_font("V", "", 14)
        p.set_xy(x, y)
        p.cell(ancho, 6, t, align="C", fill=True)

    VERDE, GRIS, NEGRO = (12, 110, 55), (90, 100, 94), (20, 30, 24)
    p.set_fill_color(4, 20, 11)
    p.rect(0, 0, 210, 42, "F")
    p.set_text_color(57, 255, 126)
    p.set_font("N", "", 20)
    p.set_xy(15, 14)
    p.cell(0, 10, "NELUXLABS")
    p.set_font("V", "", 15)
    p.set_xy(15, 26)
    p.cell(0, 8, "Laboratorios resueltos")
    p.set_y(50)
    linea(nombre, 22, NEGRO, 9)
    linea((f"Código {codigo} · " if codigo else "") + f"{len(orden)} resueltos · generado el {ahora:%d/%m/%Y %H:%M}", 14, NEGRO, 7)
    if res:
        linea(f"Puntaje {res['puntos']} de {res['maximo']} · Pistas usadas {res['pistas']}/{res['pistas_total']}", 18, VERDE, 8)
    p.ln(4)

    # resumen
    p.set_font("V", "", 13)
    p.set_text_color(*GRIS)
    for t, x in (("CLASE", 15), ("LABORATORIO", 32), ("PISTAS", 100), ("PTS", 116), ("CVSS", 130), ("PROB.", 145), ("CRITICIDAD", 165)):
        p.text(x, p.get_y() + 4, t)
    p.ln(6)
    for k in orden:
        l, h = LABS[k], hechos[k]
        if p.get_y() > 268:
            p.add_page()
        y = p.get_y()
        p.set_draw_color(200, 215, 206)
        p.line(15, y, 195, y)
        p.set_font("V", "", 14)
        p.set_text_color(*NEGRO)
        p.text(15, y + 5.5, str(l["clase"]))
        p.text(32, y + 5.5, ok(l["nombre"])[:34])
        p.text(100, y + 5.5, f"{h['pistas']}/{len(l['pistas'])}")
        if puntaje:
            p.text(116, y + 5.5, str(puntaje(k, h)))
        if h["criticidad"]:
            p.text(130, y + 5.5, f"{cvss.puntaje(cvss.leer(h['vector'])):.1f}")
            p.text(145, y + 5.5, h["probabilidad"])
            etiqueta(h["criticidad"], 165, y + 1, 30)
        else:
            p.text(130, y + 5.5, "Sin evaluar")
        p.set_y(y + 8)
    p.ln(6)

    # detalle
    for k in orden:
        l, h = LABS[k], hechos[k]
        if p.get_y() > 235:
            p.add_page()
        linea(f"Clase {l['clase']} · {l['nombre']}", 17, VERDE, 7)
        linea(f"{l['vuln']} · {l['owasp']} · {h['fecha']}" + (f" · resuelto {h['veces']} veces" if h["veces"] > 1 else ""), 13, GRIS)
        linea(f"Pistas usadas: {h['pistas']}/{len(l['pistas'])}" + (f" · {puntaje(k, h)} de {maximo(k)} puntos" + (f" (incluye {h['bono']} por tu evaluación)" if h["bono"] else "") if puntaje else ""), 13, GRIS)
        linea(h["como"], 14, NEGRO)
        if h["criticidad"]:
            x = cvss.puntaje(cvss.leer(h["vector"]))
            y = p.get_y() + 1.5
            etiqueta(h["criticidad"], 15, y, 26)
            p.set_text_color(*NEGRO)
            p.text(45, y + 4.6, ok(f"según el alumno · probabilidad {h['probabilidad'].lower()} · puntaje {x:.1f} ({cvss.nivel(x)})"))
            p.set_y(y + 7)
            linea(h["vector"], 12, GRIS, 5)
        else:
            linea("Criticidad sin evaluar", 13, GRIS)
        p.ln(5)

    if p.get_y() > 245:
        p.add_page()
    linea("Escala de CVSS 3.1", 14, GRIS, 7)
    y = p.get_y()
    for i, (n, _, r) in enumerate(cvss.ESCALA):
        etiqueta(n, 15 + i * 36.5, y, 34)
        p.set_font("V", "", 13)
        p.text(23 + i * 36.5, y + 11, r)
    return bytes(p.output())
