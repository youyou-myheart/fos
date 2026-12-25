.PHONY: all build test clean

BIN_DIR ?= bin
SERVICES := fos-gateway fos-meta fos-data fos-iam fos-gc fos-rebalancer fosctl

all: build

build:
	@mkdir -p $(BIN_DIR)
	@for svc in $(SERVICES); do \
		echo "Building $$svc..."; \
		go build $(GOFLAGS) -o $(BIN_DIR)/$$svc ./cmd/$$svc; \
	done

build-fstore:
	@mkdir -p $(BIN_DIR)
	@for svc in $(SERVICES); do \
		echo "Building $$svc (-tags=fstore)..."; \
		CGO_ENABLED=1 go build -tags=fstore $(GOFLAGS) -o $(BIN_DIR)/$$svc ./cmd/$$svc; \
	done

test:
	go test -race -v ./...

clean:
	rm -rf $(BIN_DIR)
