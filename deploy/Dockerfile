FROM ghcr.io/astral-sh/uv:0.14.0 AS uv
FROM python:3.13-slim
COPY --from=uv /uv /usr/local/bin/uv
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app/src DATA_DIR=/data PATH="/app/.venv/bin:$PATH"
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project --no-cache && useradd --uid 10001 --create-home app && install -d -m 700 -o app /data
COPY alembic.ini ./
COPY migrations migrations
COPY src src
USER app
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "from urllib.request import urlopen; urlopen('http://127.0.0.1:8080/ready',timeout=3)"
CMD ["sh","-c","umask 077 && alembic upgrade head && exec python -m vps_bot"]
