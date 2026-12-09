#!/bin/sh
# Production entrypoint: apply database migrations, then start the API.
# Works on Render, Fly, Railway, Northflank and docker compose.
set -e

echo "Applying database migrations..."
alembic upgrade head

PORT="${PORT:-8000}"
echo "Starting CIPHER AI API on port ${PORT}"
# --proxy-headers: trust X-Forwarded-* from the platform / Cloudflare proxy so
# client IPs (rate limiting, audit log) are real. One worker fits free-tier RAM
# and keeps the in-memory rate limiter consistent.
exec uvicorn app.main:app \
  --host 0.0.0.0 --port "${PORT}" \
  --workers "${WEB_CONCURRENCY:-1}" \
  --proxy-headers --forwarded-allow-ips="*"
