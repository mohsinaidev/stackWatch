FROM ghcr.io/astral-sh/uv:0.7 AS uv-bin

FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    PATH="/app/.venv/bin:$PATH"

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        openssh-client \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 1000 stackwatch \
    && useradd --uid 1000 --gid 1000 --create-home --shell /usr/sbin/nologin stackwatch

COPY --from=uv-bin /uv /usr/local/bin/uv

WORKDIR /app

COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project

COPY config ./config
COPY src ./src
COPY templates ./templates
COPY static ./static
COPY assets ./assets
COPY gunicorn.conf.py ./
COPY deploy/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

RUN chmod +x /usr/local/bin/docker-entrypoint.sh \
    && uv sync --frozen --no-dev \
    && mkdir -p /app/certs /app/credentials /app/state /home/stackwatch/.ssh \
    && chown -R stackwatch:stackwatch /app /home/stackwatch

EXPOSE 8443

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["gunicorn", "-c", "gunicorn.conf.py", "config.wsgi:get_app()"]
