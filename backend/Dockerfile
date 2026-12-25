FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1
WORKDIR /app

# Dependencies first, for layer caching.
COPY pyproject.toml ./
RUN python -c "import tomllib; print(*tomllib.load(open('pyproject.toml', 'rb'))['project']['dependencies'], sep='\n')" > /tmp/requirements.txt \
    && pip install -r /tmp/requirements.txt

COPY . .
RUN useradd -m -u 1000 mjolnir \
    && install -d -o mjolnir -g mjolnir -m 700 /var/lib/mjolnir/keys
USER mjolnir
ENV MJOLNIR_KEY_DIR=/var/lib/mjolnir/keys
VOLUME /var/lib/mjolnir/keys

ARG APP_VERSION=dev
ENV MJOLNIR_VERSION=$APP_VERSION
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --start-interval=2s --retries=3 \
    CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/api/health', timeout=4)"]
CMD ["sh", "-c", "alembic upgrade head && exec uvicorn mjolnir.main:app --host 0.0.0.0 --port 8000"]
