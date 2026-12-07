FROM python:3.10-slim

ENV PYTHONUNBUFFERED=1

WORKDIR /app

COPY server /app/server
RUN pip install --no-cache-dir -r /app/server/requirements.txt
RUN mkdir -p /app/data

EXPOSE 5000 4050

CMD ["sh", "-c", "while true; do python3 /app/server/keygen.py; sleep 1; done & python3 /app/server/server.py"]
