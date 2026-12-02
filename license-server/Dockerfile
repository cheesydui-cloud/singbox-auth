FROM python:3.12-alpine

WORKDIR /app

COPY license-server/server.py /app/server.py
COPY license-server/installer/install-singbox-yyds.sh /app/installer/install-singbox-yyds.sh
COPY install.sh /app/install.sh

ENV SCRIPT_PATH=/app/installer/install-singbox-yyds.sh \
    INSTALL_SH_PATH=/app/install.sh \
    DATA_PATH=/data/store.json \
    PORT=8787

EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/healthz', timeout=2).read()"

CMD ["python", "-u", "/app/server.py"]
