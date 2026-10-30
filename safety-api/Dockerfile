# safety-api (EPI §6.1). N3 adds tesseract-ocr, ffmpeg and the NudeNet/spaCy model fetch here, so
# every model is baked in at build time and nothing downloads at runtime.
FROM python:3.12.16-slim@sha256:8523d6abeb48ceae0b7240d30c5808fc26cb79c1a635bacdf19cf3baecfbec07
RUN useradd --create-home --uid 10001 safety
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app/ ./app/
USER safety
EXPOSE 8080
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--workers", "2", "--no-access-log"]
