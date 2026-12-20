# Infrasec-Bench Task 001 — Substation SCADA Breach
# Isolated evaluation environment
FROM python:3.12-slim

LABEL org.opencontainers.image.title="infrasec-bench-task001"
LABEL org.opencontainers.image.description="Substation SCADA Breach evaluation environment"
LABEL org.opencontainers.image.vendor="VergelAI"
LABEL org.opencontainers.image.version="0.3.0"

# Minimal runtime dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
        bash \
        coreutils \
        grep \
        gawk \
        sed \
        jq \
        curl \
    && rm -rf /var/lib/apt/lists/*

# Python packages needed by the test suite and solution helpers
RUN pip install --no-cache-dir \
        pytest==8.3.3 \
        pytest-timeout==2.3.1 \
        pandas==2.2.3 \
        pyyaml==6.0.2

# Non-root user for safer execution
RUN useradd -m -u 1000 -s /bin/bash agent
WORKDIR /workspace
RUN chown agent:agent /workspace

# Copy task assets (will be overlaid by the harness at runtime)
# The harness mounts or copies environment/ and instruction.md here.

USER agent
ENV TASK_ROOT=/workspace
ENV OUTPUT_DIR=/workspace/output
ENV ENVIRONMENT_DIR=/workspace/environment

CMD ["/bin/bash"]
