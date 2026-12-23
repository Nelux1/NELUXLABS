import os
from fpdf import FPDF
from .labs import LABS
S = os.path.join(os.path.dirname(__file__), "static")


def armar(nombre, codigo, hechos, ahora):
    p = FPDF(); p.set_auto_page_break(True, 18); p.add_font("N", "", os.path.join(S, "PS2P.ttf")); p.add_font("V", "", os.path.join(S, "VT323-Regular.ttf")); p.add_page()
    p.set_title("NELUXLABS - " + nombre)
    ok = lambda t: "".join(c for c in t if ord(c) in p.fonts["v"].cmap)
    p.set_fill_color(4, 20, 11); p.rect(0, 0, 210, 42, "F"); p.set_text_color(57, 255, 126); p.set_font("N", "", 20); p.set_xy(15, 14); p.cell(0, 10, "NELUXLABS")
    p.set_font("V", "", 15); p.set_xy(15, 26); p.cell(0, 8, "Laboratorios resueltos")
    p.set_text_color(20, 30, 24); p.set_xy(15, 50); p.set_font("V", "", 22); p.multi_cell(180, 9, ok(nombre), new_x="LMARGIN", new_y="NEXT")
    p.set_font("V", "", 14); p.set_x(15); p.cell(0, 7, ok((f"Código {codigo} · " if codigo else "") + f"{len(hechos)} resueltos · generado el {ahora:%d/%m/%Y %H:%M}"), new_x="LMARGIN", new_y="NEXT"); p.ln(5)
    for k in sorted(hechos, key=lambda k: [int(x) for x in k.split("-")]):
        l, h = LABS[k], hechos[k]
        if p.get_y() > 250: p.add_page()
        p.set_x(15); p.set_font("V", "", 17); p.set_text_color(12, 110, 55); p.multi_cell(180, 7, f"Clase {l['clase']} · {l['nombre']}", new_x="LMARGIN", new_y="NEXT")
        p.set_x(15); p.set_font("V", "", 13); p.set_text_color(90, 100, 94); p.cell(0, 6, f"{l['vuln']} · {l['owasp']} · {h['fecha']}" + (f" · resuelto {h['veces']} veces" if h['veces'] > 1 else ""), new_x="LMARGIN", new_y="NEXT")
        p.set_x(15); p.set_font("V", "", 14); p.set_text_color(20, 30, 24); p.multi_cell(180, 6, ok(h["como"]), new_x="LMARGIN", new_y="NEXT"); p.ln(4)
    return bytes(p.output())
