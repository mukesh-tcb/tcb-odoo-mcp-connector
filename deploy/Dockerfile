# TCB Odoo MCP Gateway - hosted multi-tenant image.
# Build from the repo root:  docker build -f deploy/Dockerfile -t tcb-mcp-gateway .
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Install the package with the gateway extra (pinned versions in pyproject).
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir ".[gateway]"

# Run as a non-root user.
RUN useradd --create-home --uid 10001 appuser
USER appuser

EXPOSE 8080

# uvicorn binds inside the container; nginx terminates TLS in front of it.
ENV TCB_GW_HOST=0.0.0.0 TCB_GW_PORT=8080
CMD ["python", "-m", "tcb_mcp_gateway"]
