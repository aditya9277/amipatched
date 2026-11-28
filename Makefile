# Common development tasks. Run `make help` to list them.
# Every target is a thin wrapper around a plain go/goreleaser command, so you
# can always run the command yourself instead.

GO      ?= go
BIN     ?= bin/amipatched
VERSION ?= dev
LDFLAGS := -s -w -X github.com/aditya9277/amipatched/internal/app.Version=$(VERSION)

.PHONY: help build test race vet fmt fmt-check lint snapshot install clean

help: ## List targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-10s %s\n", $$1, $$2}'

build: ## Build ./bin/amipatched with the release flags
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/amipatched

test: ## Run all tests
	$(GO) test ./...

race: ## Run all tests with the race detector
	$(GO) test -race -count=1 ./...

vet: ## Run go vet
	$(GO) vet ./...

fmt: ## Format all Go files
	gofmt -w .

fmt-check: ## Fail if any Go file needs gofmt (what CI runs)
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "needs gofmt:"; echo "$$out"; exit 1; fi

lint: fmt-check vet ## gofmt check, go vet, and workflow linters if installed
	@if command -v actionlint >/dev/null; then actionlint; else echo "actionlint not installed: skipped (CI runs it)"; fi
	@if command -v zizmor >/dev/null; then zizmor .github/workflows; else echo "zizmor not installed: skipped (CI runs it)"; fi

snapshot: ## Local release dry run into ./dist (needs goreleaser; nothing is published or signed)
	goreleaser release --snapshot --clean --skip=sign,sbom

install: ## Install amipatched into $(go env GOPATH)/bin
	CGO_ENABLED=0 $(GO) install -trimpath -ldflags "$(LDFLAGS)" ./cmd/amipatched

clean: ## Remove build output
	rm -rf bin dist coverage.out
