FROM debian:bookworm-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends g++ make libssl-dev libsqlite3-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY cpp/ /src/
RUN make -j2

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends libssl3 libsqlite3-0 ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/build/myproxy-server /usr/local/bin/myproxy-server
COPY web/ /opt/myproxy/web/
VOLUME ["/data"]
EXPOSE 18443
ENTRYPOINT ["/usr/local/bin/myproxy-server", "-data", "/data", "-listen", ":18443", "-manage", "127.0.0.1:19090", "-web", "/opt/myproxy/web", "-peer-port", "18443"]
