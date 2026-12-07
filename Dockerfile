# Pinned by digest (multi-arch index); Dependabot proposes updates as pull requests.
FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Local OCR for image / scanned-PDF inspection (Greek + English). Without it, images are blocked.
# apt-get upgrade pulls Debian security fixes of the base image (e.g. libzstd1 CVE-2026-124851, found by trivy).
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends tesseract-ocr tesseract-ocr-ell tesseract-ocr-eng \
 && rm -rf /var/lib/apt/lists/*

COPY backend/requirements.txt .
RUN pip install --no-cache-dir --require-hashes -r requirements.txt   # exact versions + hashes (requirements.in -> lock workflow)

COPY backend/ .
COPY database/migrations/ ./migrations/
COPY frontend/ ./frontend/
COPY browser-extension/src/ ./browser-extension/src/

# No tests in the image. Never run as root; the code is read-only for the service user.
RUN rm -rf ./tests \
 && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin nexguard \
 && chown -R root:root /app && chmod -R a-w /app
USER 10001

EXPOSE 8000

# X-Forwarded-For is trusted only from the addresses in FORWARDED_ALLOW_IPS (read by uvicorn;
# set in docker-compose.yml, default 127.0.0.1). Behind a reverse proxy set it to the proxy's IP,
# otherwise every client appears as the proxy and shares one login-throttle bucket.
ENV FORWARDED_ALLOW_IPS=127.0.0.1
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--limit-concurrency", "100", "--timeout-keep-alive", "5"]
