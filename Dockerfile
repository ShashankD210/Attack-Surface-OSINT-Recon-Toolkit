FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz0b \
    libffi-dev shared-mime-info && rm -rf /var/lib/apt/lists/*

COPY scripts/requirements.txt /app/scripts/requirements.txt
RUN pip install --no-cache-dir -r scripts/requirements.txt

COPY . /app
RUN mkdir -p /app/reports /app/config

VOLUME ["/app/reports"]
ENTRYPOINT ["python", "scripts/run_pipeline.py"]
