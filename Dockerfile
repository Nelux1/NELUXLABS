FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN useradd -r -u 10001 nelux && mkdir /datos && chown nelux /datos
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY --chown=nelux app ./app
USER nelux
VOLUME /datos
EXPOSE 8000
# --keep-alive 0: con conexiones persistentes, Burp a veces responde "No response received from remote server".
CMD ["gunicorn", "-w", "1", "--threads", "64", "--keep-alive", "0", "-b", "0.0.0.0:8000", "--worker-tmp", "/dev/shm", "--no-control-socket", "app.main:app"]
