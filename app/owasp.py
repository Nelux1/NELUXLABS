_B = "https://top10.owasp.org/2025/"
TOP10 = [
    ("A01:2025", "Broken Access Control", "Control de acceso roto", _B + "A01_2025-Broken_Access_Control/"),
    ("A02:2025", "Security Misconfiguration", "Mala configuración de seguridad", _B + "A02_2025-Security_Misconfiguration/"),
    ("A03:2025", "Software Supply Chain Failures", "Fallas en la cadena de suministro", _B + "A03_2025-Software_Supply_Chain_Failures/"),
    ("A04:2025", "Cryptographic Failures", "Fallas criptográficas", _B + "A04_2025-Cryptographic_Failures/"),
    ("A05:2025", "Injection", "Inyección", _B + "A05_2025-Injection/"),
    ("A06:2025", "Insecure Design", "Diseño inseguro", _B + "A06_2025-Insecure_Design/"),
    ("A07:2025", "Authentication Failures", "Fallas de autenticación", _B + "A07_2025-Authentication_Failures/"),
    ("A08:2025", "Software or Data Integrity Failures", "Fallas de integridad de software o datos", _B + "A08_2025-Software_or_Data_Integrity_Failures/"),
    ("A09:2025", "Security Logging and Alerting Failures", "Fallas de registro y alertas", _B + "A09_2025-Security_Logging_and_Alerting_Failures/"),
    ("A10:2025", "Mishandling of Exceptional Conditions", "Mal manejo de condiciones excepcionales", _B + "A10_2025-Mishandling_of_Exceptional_Conditions/"),
    ("LLM01:2026", "Prompt Injection", "Inyección de prompt (Top 10 para LLM)", "https://genai.owasp.org/llmrisk/llm01-prompt-injection/"),
]
ENLACES = {c: u for c, _, _, u in TOP10}


def categoria(owasp):
    """Para mostrar en la explicación: a qué lista pertenece, el código, el nombre en castellano y en inglés, y el enlace."""
    c = owasp.split()[0]
    _, ingles, nombre, url = next(x for x in TOP10 if x[0] == c)
    lista = "OWASP Top 10 para aplicaciones LLM 2026" if c.startswith("LLM") else "OWASP Top 10:2025"
    return dict(lista=lista, codigo=c.split(":")[0], nombre=nombre.replace(" (Top 10 para LLM)", ""), ingles=ingles, url=url)
