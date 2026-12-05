GO         ?= go
GNO        ?= gno
REMOTE     ?= https://rpc.onyx.testnets.gno.land:443
GOROOT_DIR := $(shell $(GO) env GOROOT)

.PHONY: all build build-wasm test download gno-test

all: build build-wasm test

build:
	$(GO) build -trimpath -o parallax ./cmd/parallax

build-wasm:
	GOOS=js GOARCH=wasm $(GO) build -trimpath -ldflags="-s -w" -o web/parallax.wasm ./cmd/parallax-wasm
	@if [ -f "$(GOROOT_DIR)/lib/wasm/wasm_exec.js" ]; then \
		tr -d '\r' < "$(GOROOT_DIR)/lib/wasm/wasm_exec.js" > web/wasm_exec.js; \
	elif [ -f "$(GOROOT_DIR)/misc/wasm/wasm_exec.js" ]; then \
		tr -d '\r' < "$(GOROOT_DIR)/misc/wasm/wasm_exec.js" > web/wasm_exec.js; \
	fi

test:
	$(GO) vet ./...
	$(GO) test -v ./...

download:
	(cd ./r/parallax && $(GNO) mod download -remote-overrides "gno.land=$(REMOTE)")

gno-test: download
	$(GNO) test -v ./p/guard ./r/parallax
