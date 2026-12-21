FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    RUGSCAN_API_MEMORY_HOOK=0 \
    PORT=8088

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY models.py memory_bridge.py scanner.py pumpfun_feed.py pumpfun_worker.py auth.py ratelimit.py manage_keys.py app.py mcp_server.py ./

RUN useradd -m -u 10001 rugscan && mkdir -p /app/data && chown -R rugscan:rugscan /app
USER rugscan

EXPOSE 8088

CMD ["sh", "-c", "uvicorn app:app --host 0.0.0.0 --port ${PORT:-8088}"]
