FROM python:3.11-slim

WORKDIR /app

# System deps (curl for healthcheck, jq for debugging)
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    jq \
  && rm -rf /var/lib/apt/lists/*

# ---- Python deps ----
# We keep mirror configurable because some networks block pypi.org inside Docker.
ARG PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple
ARG PIP_TRUSTED_HOST=pypi.tuna.tsinghua.edu.cn

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

COPY requirements.txt /app/requirements.txt
RUN pip install --index-url "${PIP_INDEX_URL}" --trusted-host "${PIP_TRUSTED_HOST}" -r /app/requirements.txt

# ---- App ----
COPY app /app/app
COPY main.py /app/main.py

RUN mkdir -p /app/logs /app/data

HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 \
    CMD curl -fsS http://localhost:8000/health || exit 1

EXPOSE 8000
CMD ["python", "main.py"]
