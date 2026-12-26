GO := env -u GOROOT GOTOOLCHAIN=go1.26.12 go
PKI_GO := env GOWORK=off $(GO) -C pki
DNS_CONSUMER_GO := env GOWORK=off $(GO) -C integration/library-consumers/ad-dns
COMBINED_CONSUMER_GO := env GOWORK=off $(GO) -C integration/library-consumers/combined
TOOLS_DIR ?= $(shell $(GO) env GOPATH)/bin
STATICCHECK := $(TOOLS_DIR)/staticcheck
STATICCHECK_VERSION := staticcheck 2026.2.2 (0.8.2)
GOLANGCI_LINT := $(TOOLS_DIR)/golangci-lint
GOLANGCI_LINT_VERSION := 2.15.0
GOLANGCI_REPORT := $(TOOLS_DIR)/golangci-lint-report
GOLANGCI_REPORT_VERSION := v2.15.0-custom-gcl-7vhtuVVIxvxUNrZA1Pg5wgaJ2bZLaolk3TiBJoWQ

.PHONY: check quality format tidy lint golangci build test vet race shuffle security
.PHONY: pki-check pki-quality pki-format pki-tidy pki-lint pki-golangci pki-build pki-test pki-vet pki-race pki-shuffle
.PHONY: consumer-check dns-consumer-check combined-consumer-check lint-tools lint-report-tools lint-plugin-tool-check

check: quality build test vet race shuffle pki-check consumer-check

quality: format tidy lint golangci

format:
	@files="$$(find . -path './.git' -prune -o -path './pki' -prune -o -path './integration' -prune -o -type f -name '*.go' -print0 | xargs -0 "$$($(GO) env GOROOT)/bin/gofmt" -l)" || exit $$?; \
	if [ -n "$$files" ]; then printf 'Unformatted Go files:\n%s\n' "$$files"; exit 1; fi

tidy:
	GOPROXY=off $(GO) mod tidy -diff

lint:
	@test -x "$(STATICCHECK)" || { echo "Missing pinned Staticcheck; run make lint-tools."; exit 1; }
	@version="$$("$(STATICCHECK)" -version)" && test "$$version" = "$(STATICCHECK_VERSION)" || { echo "Wrong Staticcheck version; run make lint-tools."; exit 1; }
	env -u GOROOT GOWORK=off PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local GOPROXY=off "$(STATICCHECK)" -checks='SA*' ./...

golangci: lint-plugin-tool-check
	env -u GOROOT GOWORK=off PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local GOPROXY=off "$(GOLANGCI_REPORT)" run --config=.golangci.yml ./...

lint-tools:
	GOBIN="$(TOOLS_DIR)" $(GO) install honnef.co/go/tools/cmd/staticcheck@v0.8.2
	GOBIN="$(TOOLS_DIR)" $(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v$(GOLANGCI_LINT_VERSION)
	$(MAKE) lint-report-tools

lint-report-tools:
	@test -x "$(GOLANGCI_LINT)" || { echo "Missing pinned golangci-lint builder; run make lint-tools."; exit 1; }
	@version="$$("$(GOLANGCI_LINT)" version --short)" && test "$$version" = "$(GOLANGCI_LINT_VERSION)" || { echo "Wrong golangci-lint builder version; run make lint-tools."; exit 1; }
	env -u GOROOT PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local "$(GOLANGCI_LINT)" custom --destination "$(abspath $(TOOLS_DIR))"

lint-plugin-tool-check:
	@test -x "$(GOLANGCI_REPORT)" || { echo "Missing pinned golangci-lint report binary; run make lint-report-tools."; exit 1; }
	@version="$$("$(GOLANGCI_REPORT)" version --short)" && test "$$version" = "$(GOLANGCI_REPORT_VERSION)" || { echo "Wrong golangci-lint report/plugin version; run make lint-report-tools."; exit 1; }

build:
	GOWORK=off $(GO) build ./...

test:
	umask 0022 && GOWORK=off $(GO) test -short -count=1 -timeout=120s ./...

vet:
	GOWORK=off $(GO) vet ./...

race:
	umask 0022 && GOWORK=off $(GO) test -race -short -shuffle=1789043125467111301 -count=2 -timeout=120s ./...
	umask 0022 && GOWORK=off $(GO) test -race -short -shuffle=1789043125432650147 -count=2 -timeout=120s ./...

shuffle:
	umask 0022 && GOWORK=off $(GO) test -race -short -shuffle=on -count=3 -timeout=120s ./...

pki-check: pki-quality pki-build pki-test pki-vet pki-race pki-shuffle

pki-quality: pki-format pki-tidy pki-lint pki-golangci

pki-format:
	@files="$$(find pki -maxdepth 1 -type f -name '*.go' -exec "$$($(GO) env GOROOT)/bin/gofmt" -l {} +)" || exit $$?; \
	if [ -n "$$files" ]; then printf 'Unformatted PKI Go files:\n%s\n' "$$files"; exit 1; fi

pki-tidy:
	GOPROXY=off $(PKI_GO) mod tidy -diff

pki-lint:
	@test -x "$(STATICCHECK)" || { echo "Missing pinned Staticcheck; run make lint-tools."; exit 1; }
	@version="$$("$(STATICCHECK)" -version)" && test "$$version" = "$(STATICCHECK_VERSION)" || { echo "Wrong Staticcheck version; run make lint-tools."; exit 1; }
	cd pki && env -u GOROOT GOWORK=off PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local GOPROXY=off "$(STATICCHECK)" -checks='SA*' .

pki-golangci: lint-plugin-tool-check
	cd pki && env -u GOROOT GOWORK=off PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local GOPROXY=off "$(GOLANGCI_REPORT)" run --config=../.golangci.yml .

pki-build:
	$(PKI_GO) build ./...

pki-test:
	umask 0022 && $(PKI_GO) test -short -count=1 -timeout=120s ./...

pki-vet:
	$(PKI_GO) vet ./...

pki-race:
	umask 0022 && $(PKI_GO) test -race -short -shuffle=1789043125467111301 -count=2 -timeout=120s ./...

pki-shuffle:
	umask 0022 && $(PKI_GO) test -race -short -shuffle=on -count=3 -timeout=120s ./...

consumer-check: dns-consumer-check combined-consumer-check

dns-consumer-check:
	GOPROXY=off $(DNS_CONSUMER_GO) mod tidy -diff
	$(DNS_CONSUMER_GO) vet ./...
	$(DNS_CONSUMER_GO) test -race -short -shuffle=on -count=3 -timeout=120s ./...

combined-consumer-check:
	GOPROXY=off $(COMBINED_CONSUMER_GO) mod tidy -diff
	$(COMBINED_CONSUMER_GO) vet ./...
	$(COMBINED_CONSUMER_GO) test -race -short -shuffle=on -count=3 -timeout=120s ./...

security:
	env -u GOROOT GOWORK=off PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local "$(TOOLS_DIR)/govulncheck" ./...
	cd pki && env -u GOROOT GOWORK=off PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local "$(TOOLS_DIR)/govulncheck" ./...
