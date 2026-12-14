FROM golang:1.27.4-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY farm/scan500/main.go ./main.go
RUN CGO_ENABLED=0 go build -trimpath -o /server ./main.go

FROM alpine:3.23
COPY --from=build /server /server
USER 65532:65532
ENTRYPOINT ["/server"]
