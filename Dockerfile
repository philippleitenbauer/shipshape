# syntax=docker/dockerfile:1.7
#
# Shipshape - container update & vulnerability manager.
# One image for every mode: MODE=standalone (default) | server | agent
#
#   docker build -t shipshape .      (CI publishes ghcr.io/philippleitenbauer/shipshape)
#
# Tool versions are pinned on purpose.  Trivy v0.69.4 was a compromised release
# (March 2026): never use "latest" for the scanner, bump deliberately.
#
# The docker CLI image must track the major version Docker still maintains: the official
# image rebuilds only that one (with current compose/buildx and Go), older majors freeze.
# docker:27-cli stopped in February 2025 and piled up Go and BuildKit CVEs.  The CLI talks
# to daemons down to API 1.40 (Docker 19.03), so NAS hosts with older Docker still work.
# The FROM lines are literal so Dependabot can propose bumps; CI scans every image.
ARG PYTHON_VERSION=3.12

FROM aquasec/trivy:0.77.0 AS trivy
FROM docker:29-cli AS dockercli

FROM python:${PYTHON_VERSION}-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    DATA_DIR=/data \
    PORT=18930 \
    TLS_PORT=18931

RUN apt-get update \
 && apt-get upgrade -y \
 && apt-get install -y --no-install-recommends tini ca-certificates tzdata \
 && rm -rf /var/lib/apt/lists/*

# Static Go binaries: the docker CLI + compose/buildx plugins (compose actions run in
# helper containers from this same image) and the Trivy scanner.
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=dockercli /usr/local/libexec/docker/cli-plugins/docker-compose /usr/local/libexec/docker/cli-plugins/docker-compose
COPY --from=dockercli /usr/local/libexec/docker/cli-plugins/docker-buildx /usr/local/libexec/docker/cli-plugins/docker-buildx
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY LICENSE ./
COPY app ./app

# Fail the build early if a tool is missing or not executable on this architecture.
RUN docker --version && docker compose version && trivy --version \
 && python -c "import app.__main__, app.node.engine, app.agent.client, app.hub.api"

VOLUME ["/data"]
EXPOSE 18930 18931

# Runs as root: the Docker socket is root-equivalent anyway, and its group id differs
# between Linux distributions, Synology DSM and QNAP QTS.  See README "Security".
HEALTHCHECK --interval=60s --timeout=10s --start-period=60s --retries=3 \
  CMD ["python", "-m", "app.healthcheck"]

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["python", "-m", "app"]

LABEL org.opencontainers.image.title="Shipshape" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.description="Docker / compose update manager with vulnerability scanning (Trivy, CVSS, KEV, EPSS)"
# No shipshape.self label here: helper containers run from this image and would inherit it.
# The compose files set it on the service instead.
