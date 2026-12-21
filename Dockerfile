# AgentGuard: one image for the guard sidecar, the approval server and the MCP gateway.
#   docker build --build-arg EXTRAS=aws -t agentguard .      (aws | azure | gcp | postgres)
FROM python:3.12-slim AS build
ARG EXTRAS=postgres
WORKDIR /src
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir --prefix=/install ".[${EXTRAS}]"

FROM python:3.12-slim
RUN useradd --system --uid 10001 --home /app agentguard
COPY --from=build /install /usr/local
WORKDIR /app
USER 10001
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# config and policies are mounted at /etc/agentguard (ConfigMap); secrets come from the secret provider
ENTRYPOINT ["agentguard"]
CMD ["guard-server", "-c", "/etc/agentguard/guardrails.yaml", "--host", "0.0.0.0", "--port", "8790"]
