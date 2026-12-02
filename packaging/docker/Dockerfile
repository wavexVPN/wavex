# WAVEX gateway in a container. Build from the repository root:
#   docker build -f packaging/docker/Dockerfile -t wavex-gateway .
# Run (it needs the TUN device, network admin rights and IP forwarding inside the container):
#   docker run -d --name wavex --restart unless-stopped \
#     --cap-add NET_ADMIN --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 \
#     -p 51900:51900/udp -v wavex:/etc/wavex -e WAVEX_ENDPOINT=vpn.example.com \
#     ghcr.io/wavexvpn/wavex-gateway
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -buildid= -X main.version=${VERSION}" -o /wavex-gateway ./gateway

FROM alpine:3.20
RUN apk add --no-cache iptables ip6tables iproute2
COPY --from=build /wavex-gateway /usr/bin/wavex-gateway
VOLUME ["/etc/wavex", "/var/lib/wavex"]
EXPOSE 51900/udp
ENTRYPOINT ["/usr/bin/wavex-gateway", "container"]
