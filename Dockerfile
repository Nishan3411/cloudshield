# Built and run once with Docker 29.5 on linux/arm64 (Colima), 30 December 2026.
# The commands in each stage are the same ones the Makefile runs.

FROM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS scanner
WORKDIR /src/scanner
COPY scanner/go.mod scanner/go.sum ./
RUN go mod download
COPY scanner/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/cloudshield-iac ./cmd/cloudshield-iac

FROM node:26.15.0-trixie-slim@sha256:d1bc497dd8ceb2b022365a924f667bca16d1cfe64079911ede70f426a8346818 AS frontend
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
# The Terraform page embeds the example file from demo/.
COPY demo/ /src/demo/
RUN npm run build

FROM python:3.12.16-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    CLOUDSHIELD_HOST=0.0.0.0 CLOUDSHIELD_PORT=7500 CLOUDSHIELD_DATA_DIR=/data
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin cloudshield \
    && install -d -o cloudshield -g cloudshield -m 0700 /data
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY backend/ backend/
COPY policies/ policies/
COPY --from=scanner /out/cloudshield-iac bin/cloudshield-iac
COPY --from=frontend /src/frontend/dist frontend/dist
WORKDIR /app/backend
USER cloudshield
VOLUME /data
EXPOSE 7500
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen(f\"http://127.0.0.1:{os.environ['CLOUDSHIELD_PORT']}/healthz\", timeout=4)"]
CMD ["python", "-m", "cloudshield"]
