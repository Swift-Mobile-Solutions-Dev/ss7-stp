# syntax=docker/dockerfile:1

# ---- build -----------------------------------------------------------------
FROM golang:1.23-bookworm AS build
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
ARG VERSION=dev
ARG REVISION=unknown
ENV CGO_ENABLED=0 GOOS=linux
RUN go build -trimpath -ldflags="-s -w" -o /out/ss7-stp ./cmd/ss7-stp

# ---- runtime ---------------------------------------------------------------
# Distroless static: no shell, no package manager, non-root by default.
FROM gcr.io/distroless/static-debian12:nonroot

ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="ss7-stp" \
      org.opencontainers.image.description="SS7 SIGTRAN (M3UA/SCCP/TCAP/MAP) Signaling Transfer Point and MAP Router" \
      org.opencontainers.image.source="https://github.com/Swift-Mobile-Solutions-Dev/ss7-stp" \
      org.opencontainers.image.url="https://github.com/Swift-Mobile-Solutions-Dev/ss7-stp" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

COPY --from=build /out/ss7-stp /usr/local/bin/ss7-stp
COPY configs/example.yaml /etc/ss7-stp/config.yaml

USER 65532:65532
# M3UA over SCTP (IANA 2905) and the health/metrics HTTP endpoint.
EXPOSE 2905/sctp 9090/tcp
ENTRYPOINT ["/usr/local/bin/ss7-stp"]
CMD ["-config", "/etc/ss7-stp/config.yaml"]
