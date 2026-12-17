# One image for the judges' package: replay of a recorded run (default) and a throwaway local chain.
# Static analysis only: nothing in here installs, imports or executes a downloaded package.
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app \
    WARDMOTH_HOME=/data \
    WARDMOTH_DATA=/data

RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 wardmoth \
    && mkdir -p /app /data \
    && chown wardmoth:wardmoth /data

WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN pip install -r requirements.txt

COPY --chown=wardmoth:wardmoth . /app
RUN chmod +x /app/docker/entrypoint.sh /app/docker/check_image.sh

USER wardmoth
EXPOSE 8000
VOLUME ["/data"]
HEALTHCHECK --interval=15s --timeout=5s --start-period=60s --retries=4 \
    CMD curl -fsS http://127.0.0.1:8000/health || exit 1

ENTRYPOINT ["/app/docker/entrypoint.sh"]
CMD ["replay"]
