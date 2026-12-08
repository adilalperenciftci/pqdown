FROM golang:1.27.4-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /pqdown ./cmd/pqdown

FROM alpine:3.23
RUN apk add --no-cache ca-certificates
COPY --from=build /pqdown /usr/local/bin/pqdown
USER 65532:65532
ENTRYPOINT ["pqdown"]
