SHELL := /bin/bash
BINARY := mcp-keel
CMD := ./cmd/mcp-keel
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: all build test test-race test-e2e cover vet fmt fmt-check tidy lint check run clean

all: fmt vet test build

build:
	go build -ldflags "-X main.version=$(VERSION)" -o bin/$(BINARY) $(CMD)

test:
	go test ./...

test-race:
	go test -race ./...

# End-to-end smoke tests against a real API server (envtest) and the built
# binary over stdio. Locates the envtest assets via KUBEBUILDER_ASSETS or the
# setup-envtest default location (fetch them with setup-envtest use -p path).
# Without the assets the tests skip instead of failing.
test-e2e:
	go test -tags=e2e -count=1 ./e2e/...

cover:
	go test -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out

vet:
	go vet ./...

fmt:
	gofmt -s -w .

# Fails when gofmt would change any file; reads nothing, writes nothing.
fmt-check:
	@out=$$(gofmt -s -l .); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

tidy:
	go mod tidy

lint:
	golangci-lint run

# check is what a pull request must pass (writes nothing).
check: fmt-check vet test

# Run the server against a config (defaults to configs/config.yaml).
run:
	go run $(CMD) -config $${CONFIG:-configs/config.yaml}

clean:
	rm -rf bin coverage.out
