# safety-api (EPI §6.1). Every model is baked in at build time; nothing downloads at runtime.
FROM python:3.12.16-slim@sha256:8523d6abeb48ceae0b7240d30c5808fc26cb79c1a635bacdf19cf3baecfbec07
RUN apt-get update \
 && apt-get install -y --no-install-recommends tesseract-ocr ffmpeg \
 && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home --uid 10001 safety
WORKDIR /app
COPY requirements.txt .
# NudeNet's 320n model ships inside its wheel; loading it here fails the build if it can't run.
RUN pip install --no-cache-dir -r requirements.txt \
 && python -c "from nudenet import NudeDetector; NudeDetector()"
COPY app/ ./app/
USER safety
EXPOSE 8080
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--workers", "2", "--no-access-log"]
