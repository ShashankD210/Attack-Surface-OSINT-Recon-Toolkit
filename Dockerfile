FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz0b \
    libffi-dev shared-mime-info && rm -rf /var/lib/apt/lists/*

COPY scripts/requirements.txt /app/scripts/requirements.txt
RUN pip install --no-cache-dir -r scripts/requirements.txt

COPY . /app
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin ast \
    && mkdir -p /app/reports /app/config \
    && chown -R ast:ast /app/reports
USER ast

VOLUME ["/app/reports"]
ENTRYPOINT ["python"]
CMD ["scripts/run_pipeline.py"]
