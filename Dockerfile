FROM python:3.11-slim

WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir ".[cre]"

EXPOSE 8080
EXPOSE 8081

CMD ["qradar-cti-sync", "web", "--config", "/app/config/qradar_cti_sync.json", "--host", "0.0.0.0", "--port", "8080"]
