# syntax=docker/dockerfile:1
FROM golang:1.25-bookworm AS build
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
    -ldflags "-s -w -X main.version=${VERSION}" -o /out/pp2vw ./cmd/pp2vw

FROM debian:bookworm-slim
# Pinned third-party CLIs, checksum-verified at build time.
# pass-cli: sha256 from https://proton.me/download/pass-cli/versions.json (linux x86_64)
# bw: sha256 of bw-oss-linux zip from the bitwarden/clients cli-v${BW_VERSION} release digest
ARG PASS_CLI_VERSION=2.8.0
ARG PASS_CLI_SHA256=8219088a3cb3ec75f2e3001aff18b92939b0f5f957603109c65c09910f4cd0a6
ARG BW_VERSION=2026.11.1
ARG BW_SHA256=242d77fa741230cbc2f4972eecfc709c73e431cb46adfbd6dade1f367e5a5262
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tzdata curl unzip \
    && curl -fsSL -o /usr/local/bin/pass-cli "https://proton.me/download/pass-cli/${PASS_CLI_VERSION}/pass-cli-linux-x86_64" \
    && echo "${PASS_CLI_SHA256}  /usr/local/bin/pass-cli" | sha256sum -c - \
    && chmod 0755 /usr/local/bin/pass-cli \
    && curl -fsSL -o /tmp/bw.zip "https://github.com/bitwarden/clients/releases/download/cli-v${BW_VERSION}/bw-oss-linux-${BW_VERSION}.zip" \
    && echo "${BW_SHA256}  /tmp/bw.zip" | sha256sum -c - \
    && unzip -q /tmp/bw.zip -d /usr/local/bin bw \
    && chmod 0755 /usr/local/bin/bw \
    && rm /tmp/bw.zip \
    && apt-get purge -y --auto-remove curl unzip \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/pp2vw /usr/local/bin/pp2vw
RUN install -d -o 10001 -g 10001 -m 0700 /data /snapshots
USER 10001:10001
# fs key provider: no OS keyring in a container (see docs/pass-cli-notes.md)
ENV DATA_DIR=/data HOME=/data PROTON_PASS_KEY_PROVIDER=fs
# Unhealthy until the first successful sync, then whenever the last success is > 26 h old.
HEALTHCHECK --interval=10m --start-period=10m CMD ["pp2vw","health"]
ENTRYPOINT ["pp2vw"]
CMD ["serve"]
