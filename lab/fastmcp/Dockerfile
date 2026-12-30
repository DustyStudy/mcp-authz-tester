FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /app/requirements.txt
COPY server.py /app/server.py
USER 65534
HEALTHCHECK --interval=5s --retries=12 CMD ["python", "-c", "import socket; socket.create_connection((\"127.0.0.1\", 8000), 3).close()"]
CMD ["python", "/app/server.py"]
