FROM python:3.12-slim AS base

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

# Playwright's bundled Node driver needs libatomic1 before it can run
# `install --with-deps` (which then installs Chromium's own system deps).
RUN apt-get update && apt-get install -y --no-install-recommends libatomic1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY xss_specialist/ xss_specialist/
COPY live/ live/
COPY benchmarks/ benchmarks/
COPY verification/ verification/
COPY xss_decision/ xss_decision/
COPY consolidation/ consolidation/
COPY evaluation/ evaluation/
COPY kevgate/ kevgate/
COPY knowledge/ knowledge/
COPY registry/ registry/
COPY retrieval/ retrieval/
COPY training/ training/

# --with-deps installs the exact system libraries Chromium needs for this
# base image's Debian release (hand-maintained lists break across releases).
RUN pip install --upgrade pip && pip install . \
    && playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/*

EXPOSE 8098 8099

# ---------- testapp (default) ----------
FROM base AS testapp
# Bind all interfaces *inside the container* so the published port works.
# This is a deliberately vulnerable app: only publish it to localhost (see docker-compose.yml).
CMD ["python", "-c", "from live.testapp_v2 import serve; s=serve(host='0.0.0.0', port=8098); import time;\nwhile True: time.sleep(3600)"]

# ---------- scoring API ----------
FROM base AS scorer
CMD ["uvicorn", "benchmarks.scoring_api:app", "--host", "0.0.0.0", "--port", "8099"]

# ---------- full benchmark ----------
FROM base AS bench
CMD ["python", "-m", "live.livebench"]
