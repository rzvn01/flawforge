# Pinned releases; override them with --build-arg, for example for a mirror or a digest.
ARG NODE_IMAGE=node:24-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202
ARG GO_IMAGE=golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa
FROM ${NODE_IMAGE} AS pages
WORKDIR /src/ui
COPY ui/package.json ui/package-lock.json ui/.npmrc ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY ui/ ./
RUN npm run build

FROM ${GO_IMAGE} AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN rm -rf web/public
COPY --from=pages /src/web/public web/public
ARG VERSION=
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w ${VERSION:+-X github.com/rzvn01/flawforge/internal/server.Version=$VERSION}" -o /flawforge ./cmd/flawforge && mkdir -p /files && mkdir -m 1777 /files/tmp

# Nothing in it but the program: no shell, and no other package that needs updates.
FROM scratch
COPY --from=build /files/ /
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY LICENSE /licenses/
COPY web/licenses/ /licenses/
COPY --from=pages /src/web/public/licenses.txt /licenses/
COPY --from=build /flawforge /usr/local/bin/flawforge
ENV MODE=live PORT=4317
# The program belongs to root and writes no files in live mode, so the root file system can be read-only.
USER 1000:1000
LABEL org.opencontainers.image.title="FlawForge" \
      org.opencontainers.image.description="Works through the findings of Wazuh, Trivy, Greenbone and other vulnerability scanners: patch plan, decisions, deadlines and proof of the fix" \
      org.opencontainers.image.url="https://flawforge.org" \
      org.opencontainers.image.documentation="https://flawforge.org/docs/docker" \
      org.opencontainers.image.source="https://github.com/rzvn01/flawforge" \
      org.opencontainers.image.licenses="Apache-2.0"
EXPOSE 4317 9464
# For plain Docker and Compose; Kubernetes uses the probes of the chart.
HEALTHCHECK --interval=30s --timeout=5s --start-period=5m --retries=3 CMD ["/usr/local/bin/flawforge", "health"]
CMD ["/usr/local/bin/flawforge"]
