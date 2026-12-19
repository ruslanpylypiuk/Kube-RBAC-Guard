# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG TARGETOS TARGETARCH VERSION
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w -X main.version=$VERSION" -o /out/kuberbacguard ./cmd/kuberbacguard

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/kuberbacguard /usr/local/bin/kuberbacguard
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/kuberbacguard"]
