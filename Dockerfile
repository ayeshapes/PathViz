FROM python:3.11-slim

# `traceroute` is the OS fallback (engine/fallback.py) used when raw sockets are unavailable.
RUN apt-get update && apt-get install -y --no-install-recommends traceroute \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt gunicorn

COPY . .

ENV PATHVIZ_HOST=0.0.0.0 \
    PATHVIZ_OPEN_BROWSER=0 \
    PATHVIZ_DB_PATH=/data/pathviz.db
EXPOSE 5000

# The slim image has no curl, so the check uses Python's urllib. A non-200 answer (503 when the
# database cannot be opened) raises HTTPError and the command exits 1.
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request as u; u.urlopen('http://127.0.0.1:%s/healthz' % (os.getenv('PORT') or 5000), timeout=3)"]

# ONE worker on purpose: app.py starts the monitor thread at import and keeps the list of
# monitored targets in memory, so several worker processes would each run their own copy.
# Threads give concurrency instead. --timeout covers a slow trace plus cold DNS lookups.
# Runs as root inside the container, but docker-compose drops every capability except NET_RAW.
# sh expands $PORT (Railway assigns it); exec makes gunicorn PID 1 so it receives SIGTERM.
CMD ["sh", "-c", "exec gunicorn -w 1 --threads 8 --timeout 120 --access-logfile - -b 0.0.0.0:${PORT:-5000} app:app"]