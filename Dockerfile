# syntax=docker/dockerfile:1.7

# ---------------------------------------------------------------------------
# Stage 1: Build isolated virtual environment with AI Airlock v2 full stack
# ---------------------------------------------------------------------------
FROM python:3.12-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /build

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY config ./config

RUN pip install --upgrade pip setuptools wheel && \
    pip install ".[all]"

# ---------------------------------------------------------------------------
# Stage 2: Minimal non-root production runtime image
# ---------------------------------------------------------------------------
FROM python:3.12-slim AS runtime

LABEL org.opencontainers.image.title="AI Airlock v2" \
      org.opencontainers.image.description="Transparent Privacy Firewall, Context Compiler & MCP Security Gateway for AI Agents" \
      org.opencontainers.image.version="2.0.0" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/tty627/ai-airlock"

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONUTF8=1

RUN groupadd --gid 10001 --system airlock && \
    useradd --uid 10001 --gid 10001 --system --home-dir /var/lib/airlock --shell /usr/sbin/nologin airlock && \
    mkdir -p /var/lib/airlock /etc/airlock && \
    chown -R airlock:airlock /var/lib/airlock /etc/airlock

COPY --from=builder /opt/venv /opt/venv
COPY --chown=airlock:airlock config/v2_enterprise_policy.yaml /etc/airlock/policy.yaml

USER airlock
WORKDIR /var/lib/airlock

EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8787/_airlock/health', timeout=3).status == 200 else 1)"

ENTRYPOINT ["airlock"]
CMD ["proxy", "--host", "0.0.0.0", "--port", "8787"]
