# NELUXLABS

Laboratorios de seguridad web para practicar en tu propia máquina, ordenados por clase. Cada uno es un sitio chico con una falla real. La encontrás, la explotás, conseguís la flag y registrás cómo lo hiciste.

> **Atención:** esta aplicación es vulnerable a propósito. Usala solo en tu máquina y nunca la publiques en internet.

![Pantalla de inicio con los laboratorios por clase](docs/inicio.jpg)

## Levantarlo

Necesitás [Docker](https://docs.docker.com/get-started/get-docker/).

En Kali, una sola vez:

```bash
sudo apt update && sudo apt install -y docker.io docker-compose
sudo systemctl start docker
```

En Windows o Mac, instalá Docker Desktop y dejalo abierto.

Después:

```bash
git clone https://github.com/Nelux1/NELUXLABS.git
cd NELUXLABS
sudo docker compose up -d --build
```

Abrí **http://localhost:8000**. La primera vez tarda un poco, porque descarga lo que necesita. En Windows y Mac los comandos van sin `sudo`.

| Para | Comando |
|---|---|
| Apagarlo | `sudo docker compose down` |
| Volver a prenderlo | `sudo docker compose up -d` |
| Ver errores | `sudo docker compose logs` |
| Actualizarlo | `git pull && sudo docker compose up -d --build` |
| Borrar el progreso y empezar de cero | `sudo docker compose down -v` |

## Cómo se usa

1. Entrá con tu nombre y apellido. Si te dieron un código de alumno, cargalo también. Usá siempre los mismos datos, porque tus flags dependen de ellos.
2. Elegí un laboratorio y leé el objetivo.
3. Explotá la falla hasta conseguir una flag como `NELUX{0123456789abcdef}`.
4. Cargá la flag y contá en una o dos frases cómo lo hiciste. Ahí se muestra qué falla era y cómo se corrige.
5. Desde el inicio podés descargar un comprobante en PDF.

Si te trabás, cada laboratorio tiene tres pistas.

![Consigna de un laboratorio](docs/desafio.jpg)

## Con Burp Suite o ZAP

Firefox no manda `localhost` por el proxy. En Linux, ejecutá esto una sola vez:

```bash
echo "127.0.0.1 neluxlabs.test" | sudo tee -a /etc/hosts
```

y entrá por **http://neluxlabs.test:8000**. El navegador que trae Burp funciona directo con `localhost`.

## Clases abiertas

Las clases que todavía no se vieron aparecen cerradas. Se abren en `docker-compose.yml`:

```yaml
LABS_ABIERTOS: "15,16,19"
```

Después de cambiarlo, ejecutá `sudo docker compose up -d`.

## Sin Docker

Con Python 3.11 o superior, en Linux o Mac:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
mkdir -p .datos
DATOS=.datos .venv/bin/gunicorn --threads 8 -b 127.0.0.1:8000 app.main:app
```

## Problemas comunes

- **El puerto 8000 está ocupado:** en `docker-compose.yml` cambiá `127.0.0.1:8000:8000` por `127.0.0.1:8001:8000` y entrá por el 8001. No saques el `127.0.0.1`: evita que otros equipos de tu red entren.
- **`Cannot connect to the Docker daemon`:** Docker está apagado. Ejecutá `sudo systemctl start docker`.
- **Burp dice `Unknown host: neluxlabs.test`:** falta la línea en `/etc/hosts`, o la agregaste recién y Burp todavía recuerda la respuesta anterior. Esperá medio minuto y recargá.
- **La flag no es válida:** fijate que hayas entrado con el mismo nombre y código con los que la conseguiste.

## Sumar un laboratorio

1. Agregá su ficha en `app/labs.py`: clase, consigna, pistas y explicación.
2. Creá sus rutas en `app/main.py` y su página en `app/templates/`.
3. Usá `flag("clase-número")` para generar la flag del alumno.

## Uso responsable

Practicá estas técnicas solo acá o en sistemas donde tengas autorización por escrito.

## Licencia

Código bajo licencia [MIT](LICENSE). Las tipografías Press Start 2P y VT323 usan la licencia SIL Open Font License, incluida en `app/static/`.
