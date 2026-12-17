FROM --platform=$BUILDPLATFORM golang:1.27 AS build
# Runs on the build machine and cross-compiles for the target platform,
# so an arm64 image builds without emulation.
ARG TARGETOS
ARG TARGETARCH
ENV GOOS=$TARGETOS GOARCH=$TARGETARCH
WORKDIR /go/src/github.com/DIMO-Network/tesla-oracle/
COPY . /go/src/github.com/DIMO-Network/tesla-oracle/

ENV CGO_ENABLED=0
ENV GOOS=linux
ENV GOFLAGS=-mod=vendor

RUN apt-get clean && apt-get update
RUN curl -fsSL https://deb.nodesource.com/setup_21.x | bash -
RUN apt-get install -y nodejs
RUN ls
RUN go mod tidy
RUN go mod vendor
RUN make install
RUN cd web && npm install && npm run build

FROM gcr.io/distroless/static-debian13:nonroot AS package

LABEL maintainer="DIMO <hello@dimo.zone>"

WORKDIR /

COPY --from=build /go/src/github.com/DIMO-Network/tesla-oracle/target/bin/tesla-oracle .
COPY --from=build /go/src/github.com/DIMO-Network/tesla-oracle/migrations /migrations
COPY --from=build /go/src/github.com/DIMO-Network/tesla-oracle/web/dist /dist

USER nonroot:nonroot

EXPOSE 8080
EXPOSE 8888

CMD ["/tesla-oracle"]