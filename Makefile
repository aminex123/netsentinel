GO ?= go
BINARY := ./bin/netsentinel
WEB_DIR := ./web

.PHONY: all build build-web build-go test test-race lint demo clean fixtures

all: build

build-web:
	cd $(WEB_DIR) && npm run build

build-go:
	$(GO) build -o $(BINARY) ./cmd/netsentinel

build: build-web build-go

test-web:
	cd $(WEB_DIR) && npm run typecheck && npm run test

test: test-web
	$(GO) test ./...

test-race:
	$(GO) test -race ./...

lint:
	$(GO) vet ./...
	cd $(WEB_DIR) && npm run typecheck

fixtures: build-go
	$(BINARY) gen-fixtures --dir ./testdata/pcap

demo: build
	$(BINARY) demo --bind 127.0.0.1:8080

clean:
	rm -rf ./bin ./data
