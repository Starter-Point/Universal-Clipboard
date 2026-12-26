# Universal Clipboard server: one static binary + the web/PWA client.
FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY server/go.mod server/go.sum ./
RUN go mod download
COPY server/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ucb-server . && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/ucb-server /app/ucb-server
COPY web/ /app/web/
COPY --from=build --chown=nonroot:nonroot /out/data /data
ENV UCB_DATA=/data UCB_ADDR=:8080 UCB_WEB_DIR=/app/web
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --start-interval=1s CMD ["/app/ucb-server", "health"]
ENTRYPOINT ["/app/ucb-server"]
