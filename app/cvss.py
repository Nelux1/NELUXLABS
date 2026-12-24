"""Puntaje base de CVSS 3.1, según la especificación de FIRST: https://www.first.org/cvss/v3.1/specification-document"""
import math

# clave: (nombre, pregunta, [(letra, nombre, ayuda, peso)])
METRICAS = {
    "AV": ("Vector de ataque", "¿Desde dónde se puede atacar?", [("N", "Red", "desde internet", .85), ("A", "Red cercana", "misma red local", .62), ("L", "Local", "ya dentro del equipo", .55), ("P", "Físico", "tocando el equipo", .2)]),
    "AC": ("Complejidad", "¿Depende de algo que el atacante no controla?", [("L", "Baja", "sale siempre", .77), ("H", "Alta", "hace falta una condición", .44)]),
    "PR": ("Privilegios", "¿Qué cuenta necesita?", [("N", "Ninguno", "sin iniciar sesión", .85), ("L", "Bajos", "un usuario común", .62), ("H", "Altos", "un administrador", .27)]),
    "UI": ("Interacción", "¿Otra persona tiene que hacer algo?", [("N", "Ninguna", "no hace falta", .85), ("R", "Requerida", "abrir un enlace, hacer clic", .62)]),
    "S": ("Alcance", "¿El daño llega a otro componente?", [("U", "Sin cambio", "queda en el mismo", 0), ("C", "Cambia", "pasa a otro, como el navegador", 0)]),
    "C": ("Confidencialidad", "¿Se pueden leer datos?", [("N", "Ninguna", "no se lee nada", 0), ("L", "Baja", "algunos datos", .22), ("H", "Alta", "todos, o los más sensibles", .56)]),
    "I": ("Integridad", "¿Se pueden cambiar datos?", [("N", "Ninguna", "no se cambia nada", 0), ("L", "Baja", "algunos datos", .22), ("H", "Alta", "cualquier dato", .56)]),
    "A": ("Disponibilidad", "¿Se puede cortar el servicio?", [("N", "Ninguna", "sigue funcionando", 0), ("L", "Baja", "anda peor", .22), ("H", "Alta", "deja de funcionar", .56)]),
}
ESCALA = [("Ninguna", "None", "0.0"), ("Baja", "Low", "0.1 a 3.9"), ("Media", "Medium", "4.0 a 6.9"), ("Alta", "High", "7.0 a 8.9"), ("Crítica", "Critical", "9.0 a 10.0")]
CRITICIDADES = ["Baja", "Media", "Alta", "Crítica"]
INGLES = {n: i for n, i, _ in ESCALA}
PROBABILIDADES = ["Baja", "Media", "Alta"]


def puntaje(v):
    """v: {"AV": "N", ...}. Devuelve el puntaje base, de 0.0 a 10.0."""
    p = {k: next(o[3] for o in METRICAS[k][2] if o[0] == v[k]) for k in METRICAS}
    cambia = v["S"] == "C"
    if cambia and v["PR"] != "N":
        p["PR"] = {"L": .68, "H": .5}[v["PR"]]
    iss = 1 - (1 - p["C"]) * (1 - p["I"]) * (1 - p["A"])
    impacto = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if cambia else 6.42 * iss
    if impacto <= 0:
        return 0.0
    x = min((1.08 if cambia else 1) * (impacto + 8.22 * p["AV"] * p["AC"] * p["PR"] * p["UI"]), 10)
    n = round(x * 100000)  # redondeo hacia arriba, como en el apéndice A
    return n / 100000 if n % 10000 == 0 else (math.floor(n / 10000) + 1) / 10


def nivel(x):
    return "Ninguna" if x == 0 else "Baja" if x < 4 else "Media" if x < 7 else "Alta" if x < 9 else "Crítica"


def vector(v):
    return "CVSS:3.1/" + "/".join(f"{k}:{v[k]}" for k in METRICAS)


def leer(t):
    """De texto a {"AV": "N", ...}, o {} si está vacío."""
    return dict(x.split(":") for x in t.split("/")[1:]) if t else {}
