# Pebble, the Let's Encrypt test server, built from source. Used by
# dev/try-edge.sh to obtain certificates through real ACME with a real
# HTTP-01 check, without touching the public Let's Encrypt service.
FROM golang:alpine AS build
RUN apk add --no-cache git \
 && git clone --depth 1 --branch v2.10.3 https://github.com/letsencrypt/pebble /src
WORKDIR /src
RUN CGO_ENABLED=0 go build -o /pebble ./cmd/pebble

FROM alpine:3
COPY --from=build /pebble /usr/bin/pebble
COPY --from=build /src/test /test
COPY config.json /config.json
ENTRYPOINT ["/usr/bin/pebble", "-config", "/config.json"]
