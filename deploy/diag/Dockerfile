FROM mcr.microsoft.com/playwright/python:v1.52.0-noble

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src

WORKDIR /app

RUN pip install --no-cache-dir playwright==1.52.0 aiohttp httpx && \
    useradd --uid 10001 --create-home diaguser

COPY src/vps_bot/site_diag.py /app/src/vps_bot/site_diag.py
RUN printf '' > /app/src/vps_bot/__init__.py
COPY deploy/diag/worker.py /app/worker.py

USER 10001

EXPOSE 8090
CMD ["python", "/app/worker.py"]
