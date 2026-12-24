"""Puntaje de los laboratorios: lo que vale cada uno y cuánto resta cada pista."""
from .labs import LABS

ESPERA = {"Fácil": 5, "Medio": 8, "Difícil": 12}  # minutos entre una pista y la siguiente, contados desde que se abre el laboratorio
PUNTOS = {"Fácil": 100, "Medio": 200, "Difícil": 300}
DESCUENTO = .25  # cada pista resta un cuarto de lo que vale el laboratorio
BONO_CRITICIDAD = .2  # elegir la misma criticidad que la referencia suma un 20 %
BONO_CVSS, CERCA = .1, 1.0  # y un puntaje CVSS a 1.0 o menos del de referencia, otro 10 %


def puntaje(lab, pistas):
    return round(PUNTOS[LABS[lab]["nivel"]] * max(0, 1 - DESCUENTO * pistas))


def bono(lab, vector, criticidad):
    """Se calcula al registrar el laboratorio y queda fijo: cambiar la evaluación después no lo mueve."""
    from . import cvss
    from .informe.datos import HALLAZGOS, riesgo
    h = HALLAZGOS.get(lab)
    if not h or not vector:
        return 0
    base, b = PUNTOS[LABS[lab]["nivel"]], 0
    if criticidad == riesgo(h):
        b += base * BONO_CRITICIDAD
    if abs(cvss.puntaje(cvss.leer(vector)) - cvss.puntaje(cvss.leer(h["vector"]))) <= CERCA:
        b += base * BONO_CVSS
    return round(b)


def maximo(lab):
    return round(PUNTOS[LABS[lab]["nivel"]] * (1 + BONO_CRITICIDAD + BONO_CVSS))


def de(lab, h):
    """Puntaje de un logro: lo que vale con las pistas descontadas, más el bono por tu evaluación."""
    return puntaje(lab, pistas_de(h)) + (h["bono"] if "bono" in h.keys() else 0)


def pistas_de(h):
    """Pistas que usó en un logro (fila de la base o diccionario)."""
    return h["pistas"] if "pistas" in h.keys() else 0


def resumen(hechos, labs):
    """Puntaje y pistas sobre una lista de laboratorios."""
    hechos = {k: h for k, h in hechos.items() if k in labs}
    return dict(puntos=sum(de(k, h) for k, h in hechos.items()), maximo=sum(maximo(k) for k in labs),
                pistas=sum(pistas_de(h) for h in hechos.values()), pistas_total=sum(len(LABS[k]["pistas"]) for k in labs))
