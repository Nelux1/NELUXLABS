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

### Prender y apagar

Al apagar o reiniciar la PC, NELUXLABS queda apagado. Para volver a prenderlo, entrá a la carpeta y ejecutá el script de nuevo:

```bash
cd NELUXLABS
./instalar.sh
```

Prendido usa unos 150 a 200 MB de RAM. Si no lo vas a usar, apagalo, también desde la carpeta:

```bash
cd NELUXLABS
sudo docker compose down
sudo systemctl stop docker
```

El último comando apaga Docker y libera toda la memoria. `./instalar.sh` lo vuelve a prender.

| Para | Comando (siempre dentro de la carpeta `NELUXLABS`) |
|---|---|
| Apagarlo | `sudo docker compose down` |
| Apagar también Docker | `sudo systemctl stop docker` |
| Volver a prenderlo | `./instalar.sh` |
| Ver errores | `sudo docker compose logs` |
| Actualizarlo | `git pull && ./instalar.sh` |
| Borrar el progreso y empezar de cero | `sudo docker compose down -v` |

Si un comando de Docker dice `no configuration file provided`, no estás en la carpeta: hacé `cd NELUXLABS` primero.

### Qué se guarda al apagar

No se pierde nada: tus laboratorios resueltos, las criticidades, las pistas y el puntaje quedan guardados en tu máquina, aunque apagues NELUXLABS, reinicies la PC o lo actualices. Solo se borran con `sudo docker compose down -v`.

Lo que sí tenés que hacer al volver es **entrar con el mismo nombre y apellido, y el mismo código de alumno si tenías uno**. Tu progreso y tus flags están atados a esos datos. No importan las mayúsculas, los acentos ni los espacios de más, pero si escribís otro nombre, o te olvidás el código, empezás de cero como si fueras otra persona. Si ya resolviste algún laboratorio, en la pantalla de entrada aparece **Seguir donde quedaste**, con el botón **Continuar como** y tu nombre: usalo y no tenés que escribir nada.

## Cómo se usa

1. Entrá con tu nombre y apellido. Si te dieron un código de alumno, cargalo también. Usá siempre los mismos datos, porque tus flags dependen de ellos.
2. Elegí un laboratorio y leé el objetivo.
3. Explotá la falla hasta conseguir una flag como `NELUX{0123456789abcdef}`.
4. Cuando la conseguís, abajo del laboratorio aparece un aviso con la flag y dos botones: **Copiar** y **Cargarla en la consigna**. Sale aunque la flag te haya llegado por una API, un archivo, una cabecera o una cookie (con Burp, curl o la consola): al volver a la pestaña del laboratorio la vas a ver, y al abrir la consigna ya está cargada.
5. Cargá la flag y contá en una o dos frases cómo lo hiciste. Ahí se muestra qué falla era y cómo se corrige.
6. Calculá la criticidad con la calculadora CVSS 3.1, pensá la probabilidad y elegí el nivel que te parezca.
7. Desde el inicio podés descargar un comprobante en PDF, con tu explicación y tu criticidad de cada laboratorio.
8. Al terminar los laboratorios de las 24 clases, con la criticidad de cada uno, se habilita el **informe final**: un informe de pentest completo en PDF, con resumen ejecutivo, gráficos, evidencia, cálculo CVSS y recomendaciones. Compara tu evaluación con la de referencia. La clase 25 es extra: si la hacés, se suma.

8. Con **Volver a hacerlo** repetís un laboratorio con una flag nueva. Lo que ya habías resuelto sigue registrado.

Tu progreso se guarda en tu máquina y no se pierde al apagar NELUXLABS, al reiniciar la PC ni al actualizarlo. Al volver, entrá con el mismo nombre y código (ver [Qué se guarda al apagar](#qué-se-guarda-al-apagar)).

Para que la portada del informe use tu propio logo, guardalo como `app/static/logo.png` antes de instalar.

Si te trabás, cada laboratorio tiene tres pistas. En **Top 10** ves qué categorías de OWASP ya practicaste, con el enlace a cada página oficial.

![Explicación que aparece al resolver un laboratorio](docs/desafio.jpg)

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

Son 45 laboratorios de 19 clases. Se puede elegir cuáles se ven en `docker-compose.yml`; el resto aparece como "Todavía no la vimos":

```yaml
LABS_ABIERTOS: "6,7,11"
```

Después de cambiarlo, ejecutá `sudo docker compose up -d`.

## Los laboratorios se abren de a uno

Al empezar solo está abierto el primero. El siguiente se desbloquea cuando completás el anterior: cargar la flag, contar cómo la conseguiste y ponerle la criticidad. Volver a hacer un laboratorio no cierra los que ya abriste.

## Pistas y puntaje

- **Pistas:** cada laboratorio tiene 3. Se habilitan con el tiempo, contado desde que abrís el laboratorio por primera vez: una cada 5 minutos en los fáciles, 8 en los medios y 12 en los difíciles. Se abren de a una y quedan registradas.
- **Puntaje:** un laboratorio fácil vale 100 puntos, uno medio 200 y uno difícil 300. Cada pista abierta resta un 25 %.
- **Bono por la evaluación:** suma un 20 % si tu criticidad coincide con la de referencia y un 10 % si tu puntaje CVSS queda a 1.0 o menos del de referencia. Cuenta la evaluación que cargás al registrar el laboratorio: cambiarla después no mueve el puntaje.
- El inicio, el comprobante y el informe final muestran el puntaje total y las pistas usadas (por ejemplo, 2/132).

Para abrir todos de entrada, en `docker-compose.yml` cambiá:

```yaml
EN_ORDEN: "no"
```

## Sin Docker

Con Python 3.11 o superior, en Linux o Mac. Los laboratorios 17-2, 21-1, 21-3 y 23-1 no funcionan así, porque ejecutan comandos de verdad y necesitan el contenedor aislado. El 8-1 tampoco: el FTP corre en su propio contenedor.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
mkdir -p .datos
DATOS=.datos .venv/bin/gunicorn --threads 64 --keep-alive 0 -b 127.0.0.1:8000 app.main:app
```

## Problemas comunes

- **El puerto 8000 está ocupado:** en `docker-compose.yml` cambiá `127.0.0.1:8000:8000` por `127.0.0.1:8001:8000` y entrá por el 8001. No saques el `127.0.0.1`: evita que otros equipos de tu red entren.
- **Burp dice `Unknown host: neluxlabs.test`:** falta el nombre en tu máquina, o lo agregaste recién y Burp todavía recuerda la respuesta anterior. Ejecutá `./instalar.sh`, esperá medio minuto y recargá.
- **La página queda cargando:** Intercept está prendido en Burp. Apagalo.
- **`Cannot connect to the Docker daemon`:** Docker está apagado. Ejecutá `./instalar.sh`.
- **El script queda en `Prendiendo Docker` un par de minutos:** no está colgado. En Kali suelen estar prendidos NetworkManager y `systemd-networkd` a la vez. Docker espera a que el sistema diga que hay red, y `systemd-networkd` no lo dice nunca hasta que se rinde, a los 2 minutos. Para que arranque al instante, apagá el que no usás (tu red la sigue manejando NetworkManager):
  ```bash
  sudo systemctl disable --now systemd-networkd-wait-online.service systemd-networkd.service systemd-networkd.socket
  ```
- **La flag no es válida:** fijate que hayas entrado con el mismo nombre y código con los que la conseguiste.

## Sumar un laboratorio

1. Agregá su ficha en `app/labs_mas.py`: clase, consigna, pistas, categoría de OWASP y explicación.
2. Creá sus rutas en `app/laboratorios.py`.
3. Usá `flag("clase-número")` para generar la flag del alumno.

## Cómo está aislado

- **Portal:** escucha solo en `127.0.0.1`. Corre sin privilegios y con el disco en modo lectura.
- **Taller:** es otro contenedor, donde se ejecutan los comandos de los laboratorios de RCE. No tiene internet, ni puertos abiertos, ni acceso al progreso.
- **Servicios:** es el contenedor del laboratorio 8-1. Abre un FTP (2121) y un SSH falso (2122) solo en `127.0.0.1`, más los puertos 30000 a 30009 para el modo pasivo del FTP. No tiene datos del portal.
- **Empleada:** es el contenedor del laboratorio 12-1. Entra a la intranet por HTTP cada 20 segundos. Solo está en la red `oficina`, que es interna y sin internet. En tu equipo esa red aparece como la interfaz `nl-oficina`.

## Herramientas de las clases 8 a 12

Los laboratorios de estas clases se resuelven con las herramientas de la clase, apuntadas siempre a tu propia máquina:

- **8-1:** `nmap -sV -sC -p 2100-2200 127.0.0.1` y un cliente FTP.
- **9-1:** `wpscan --url http://neluxlabs.test:8000/lab/9-1/ -e u,p,cb --plugins-detection passive`
- **9-2:** `nuclei -u http://neluxlabs.test:8000/lab/9-2 -tags git` y [git-dumper](https://github.com/arthaud/git-dumper) (`pip install git-dumper`).
- **10-1 y 10-2:** el navegador y sus DevTools (pestaña Red, Editar y reenviar). Quien ya conozca Burp o ZAP también los puede usar.
- **12-1:** Wireshark sobre la interfaz `nl-oficina`, con el filtro `http.request.method == "POST"`. En el paquete, abrí "HTML Form URL Encoded" o usá clic derecho, Seguir, Flujo HTTP.

Antes de empezar:

- **Si ya tenías NELUXLABS instalado**, actualizalo y reconstruí los contenedores para que se creen el FTP del 8-1 y la empleada del 12-1:
  ```bash
  git pull
  sudo docker compose up -d --build
  ```
- **WPScan** pide actualizar su base la primera vez que lo corrés. Si no tenés internet o no querés esperar, agregá `--no-update`. Si repetís un escaneo y ves resultados viejos, agregá `--clear-cache`.
- **git-dumper** no viene instalado en Kali. Instalalo con `pipx install git-dumper` (o `pip install git-dumper` dentro de un entorno virtual).
- **Wireshark** necesita permiso para capturar. Abrilo con `sudo wireshark`, o agregá tu usuario al grupo con `sudo usermod -aG wireshark $USER` y volvé a iniciar sesión. La interfaz `nl-oficina` solo existe con NELUXLABS levantado: si no la ves, corré `ip link` y `sudo docker compose up -d --build`. En Windows o Mac, Docker corre dentro de una máquina virtual y esa red no se ve desde el equipo: hacé este lab en Kali.
- **Nuclei** usa sus plantillas. Si es la primera vez, corré `nuclei -update-templates`.

Las herramientas pueden recorrer los laboratorios 9-1, 9-2 y 10-1 sin la cookie de NELUXLABS (el 12-1 también, porque lo usa la empleada). La flag aparece cuando abrís la página final en el navegador, con tu nombre ya cargado.

## Uso responsable

Practicá estas técnicas solo acá o en sistemas donde tengas autorización por escrito.

## Créditos

La calculadora sigue la [especificación de CVSS 3.1](https://www.first.org/cvss/v3.1/specification-document). CVSS es propiedad de FIRST.Org, Inc.

## Licencia

Código bajo licencia [MIT](LICENSE). Las tipografías Press Start 2P y VT323 usan la licencia SIL Open Font License, incluida en `app/static/`.
