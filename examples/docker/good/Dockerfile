# syntax=docker/dockerfile:1
# Multi-stage build: pinned bases, secrets via BuildKit mounts, non-root
# final stage with a HEALTHCHECK.
FROM python:3.13.1-slim-bookworm AS build
WORKDIR /src
COPY requirements.txt .
RUN --mount=type=secret,id=pip_index_token \
    PIP_INDEX_URL="https://__token__:$(cat /run/secrets/pip_index_token)@pypi.example.internal/simple" \
    pip install --no-cache-dir --prefix=/install -r requirements.txt
COPY app/ ./app/

FROM python:3.13.1-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin app
COPY --from=build /install /usr/local
COPY --from=build /src/app /app
WORKDIR /app
USER 10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz')"]
CMD ["python", "-m", "app"]
