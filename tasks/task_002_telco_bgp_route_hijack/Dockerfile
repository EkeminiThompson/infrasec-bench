# Infrasec-Bench Task 002 — Telco BGP Route Hijack
FROM python:3.12-slim

LABEL org.opencontainers.image.title="infrasec-bench-task002"
LABEL org.opencontainers.image.description="Telco BGP Route Hijack evaluation environment"
LABEL org.opencontainers.image.vendor="VergelAI"
LABEL org.opencontainers.image.version="0.3.0"

RUN apt-get update && apt-get install -y --no-install-recommends \
        bash \
        coreutils \
        grep \
        gawk \
        sed \
        jq \
        curl \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir \
        pytest==8.3.3 \
        pytest-timeout==2.3.1 \
        pandas==2.2.3 \
        pyyaml==6.0.2

RUN useradd -m -u 1000 -s /bin/bash agent
WORKDIR /workspace
RUN chown agent:agent /workspace

USER agent
ENV TASK_ROOT=/workspace
ENV OUTPUT_DIR=/workspace/output
ENV ENVIRONMENT_DIR=/workspace/environment

CMD ["/bin/bash"]
