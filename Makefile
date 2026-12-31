BINARY := ittunnel
VERSION := $(shell cat VERSION 2>/dev/null || echo v1.0.0)
LDFLAGS := -s -w -X main.Version=$(VERSION)

.PHONY: build test vet clean linux

build:
	go build -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/ittunnel

vet:
	go vet ./...

test:
	go test -v -race ./...

linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-amd64 ./cmd/ittunnel
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-arm64 ./cmd/ittunnel
	cd dist && sha256sum $(BINARY)-linux-* > SHA256SUMS.txt

clean:
	rm -rf $(BINARY) dist
