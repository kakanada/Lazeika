FROM golang:1.23-bookworm AS build
WORKDIR /src
COPY go.mod go.sum* ./
COPY . .
RUN go mod tidy && CGO_ENABLED=0 go build -o /out/myproxy-server ./cmd/server

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/myproxy-server /usr/local/bin/myproxy-server
VOLUME ["/data"]
EXPOSE 443 9090
ENV MYPROXY_DATA=/data
ENV MYPROXY_LISTEN=:443
ENV MYPROXY_MANAGE=0.0.0.0:9090
ENV MYPROXY_PEER_PORT=443
ENTRYPOINT ["/usr/local/bin/myproxy-server"]
