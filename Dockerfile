# syntax=docker/dockerfile:1.7
# Multi-stage build: dependencies compiled in a builder, copied into a slim, non-root runtime.
# For reproducible production builds, pin the base images by digest (python:3.13-slim@sha256:...).

ARG PYTHON_IMAGE=python:3.13-slim

FROM ${PYTHON_IMAGE} AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
RUN python -m venv /opt/venv
COPY pyproject.toml README.md ./
COPY src ./src
RUN /opt/venv/bin/pip install ".[postgres,redis,otel,fast]" \
 && /opt/venv/bin/pip uninstall -y pip setuptools wheel   # no installers in the runtime venv

FROM ${PYTHON_IMAGE} AS runtime
ARG VERSION=0.1.0
LABEL org.opencontainers.image.title="aegis" \
      org.opencontainers.image.description="Security and reliability runtime for LLM agents" \
      org.opencontainers.image.version="${VERSION}"
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AEGIS_POLICY_PATH=/app/policies \
    AEGIS_STORE_URL=sqlite:////data/aegis.db
# Patched OS packages, no pip in the runtime image, non-root user
RUN apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/* \
 && (python -m pip uninstall -y pip setuptools wheel || true) \
 && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin aegis \
 && mkdir -p /data && chown 10001:10001 /data
COPY --from=build /opt/venv /opt/venv
COPY policies/default.yaml /app/policies/default.yaml
WORKDIR /app
USER 10001
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import sys,urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2).status == 200 else 1)"]
ENTRYPOINT ["aegis"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8080"]
