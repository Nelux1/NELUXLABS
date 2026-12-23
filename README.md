# NELUXLABS

Laboratorios de seguridad web para practicar en tu propia máquina, ordenados por clase. Cada uno es un sitio chico con una falla real. La encontrás, la explotás, conseguís la flag y registrás cómo lo hiciste.

> **Atención:** esta aplicación es vulnerable a propósito. Usala solo en tu máquina y nunca la publiques en internet.

![Pantalla de inicio con los laboratorios por clase](docs/inicio.jpg)

## Levantarlo en Kali

```bash
git clone https://github.com/Nelux1/NELUXLABS.git
cd NELUXLABS
./instalar.sh
```

Cuando termine, abrí **http://neluxlabs.test:8000**

El script instala Docker si te falta, lo prende, agrega el nombre `neluxlabs.test` a tu máquina para poder usar Burp o ZAP, y levanta los laboratorios. Te pide tu contraseña. La primera vez tarda, porque descarga lo que necesita.

Docker se apaga al reiniciar la PC. Para volver a prender todo, ejecutá `./instalar.sh` de nuevo: tu progreso no se pierde.

| Para | Comando |
|---|---|
| Apagarlo | `sudo docker compose down` |
| Volver a prenderlo | `./instalar.sh` |
| Ver errores | `sudo docker compose logs` |
| Actualizarlo | `git pull && ./instalar.sh` |
| Borrar el progreso y empezar de cero | `sudo docker compose down -v` |

## Cómo se usa

1. Entrá con tu nombre y apellido. Si te dieron un código de alumno, cargalo también. Usá siempre los mismos datos, porque tus flags dependen de ellos.
2. Elegí un laboratorio y leé el objetivo.
3. Explotá la falla hasta conseguir una flag como `NELUX{0123456789abcdef}`.
4. Cargá la flag y contá en una o dos frases cómo lo hiciste. Ahí se muestra qué falla era y cómo se corrige.
5. Desde el inicio podés descargar un comprobante en PDF.
6. Con **Volver a hacerlo** repetís un laboratorio con una flag nueva. Lo que ya habías resuelto sigue registrado.

Tu progreso se guarda en tu máquina y no se pierde al apagar NELUXLABS, al reiniciar la PC ni al actualizarlo. Solo se borra con `sudo docker compose down -v`.

Si te trabás, cada laboratorio tiene tres pistas.

![Consigna de un laboratorio](docs/desafio.jpg)

## Con Burp Suite o ZAP

Son dos puertos distintos:

- **8080** es donde escuchan Burp y ZAP. Va en FoxyProxy, como siempre.
- **8000** es donde está NELUXLABS. Va solo en la dirección del navegador.

```
Firefox  →  Burp o ZAP (8080)  →  NELUXLABS (8000)
```

1. Abrí Burp o ZAP. En Burp, dejá apagado **Proxy → Intercept**.
2. Elegí el perfil de Burp o ZAP en FoxyProxy.
3. Entrá por **http://neluxlabs.test:8000**
4. Mirá **Proxy → HTTP history**: ahí aparecen tus pedidos.

No uses `localhost`: Firefox no manda esa dirección por el proxy y no vas a ver nada en Burp. Esta misma ayuda está en el sitio, en "Usar Burp o ZAP".

## En Windows o Mac

Instalá [Docker Desktop](https://docs.docker.com/get-started/get-docker/), dejalo abierto y ejecutá dentro de la carpeta:

```bash
docker compose up -d --build
```

Para usar el proxy, agregá el nombre una sola vez. En Windows, desde PowerShell como administrador:

```powershell
Add-Content C:\Windows\System32\drivers\etc\hosts "`n127.0.0.1 neluxlabs.test"
```

En Mac:

```bash
echo "127.0.0.1 neluxlabs.test" | sudo tee -a /etc/hosts
```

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
DATOS=.datos .venv/bin/gunicorn --threads 8 --keep-alive 0 -b 127.0.0.1:8000 app.main:app
```

## Problemas comunes

- **El puerto 8000 está ocupado:** en `docker-compose.yml` cambiá `127.0.0.1:8000:8000` por `127.0.0.1:8001:8000` y entrá por el 8001. No saques el `127.0.0.1`: evita que otros equipos de tu red entren.
- **Burp dice `Unknown host: neluxlabs.test`:** falta el nombre en tu máquina, o lo agregaste recién y Burp todavía recuerda la respuesta anterior. Ejecutá `./instalar.sh`, esperá medio minuto y recargá.
- **La página queda cargando:** Intercept está prendido en Burp. Apagalo.
- **`Cannot connect to the Docker daemon`:** Docker está apagado. Ejecutá `./instalar.sh`.
- **La flag no es válida:** fijate que hayas entrado con el mismo nombre y código con los que la conseguiste.

## Sumar un laboratorio

1. Agregá su ficha en `app/labs.py`: clase, consigna, pistas y explicación.
2. Creá sus rutas en `app/main.py` y su página en `app/templates/`.
3. Usá `flag("clase-número")` para generar la flag del alumno.

## Uso responsable

Practicá estas técnicas solo acá o en sistemas donde tengas autorización por escrito.

## Licencia

Código bajo licencia [MIT](LICENSE). Las tipografías Press Start 2P y VT323 usan la licencia SIL Open Font License, incluida en `app/static/`.
