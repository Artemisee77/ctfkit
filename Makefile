.PHONY: build install uninstall test test-go test-py clean sites

REPO_DIR := $(CURDIR)
BIN_DIR := bin
OSINT_BIN := $(BIN_DIR)/osint-scout
HASH_BIN := $(BIN_DIR)/hash-audit
INSTALL_DIR := $(HOME)/.local/bin

build:
	@mkdir -p $(BIN_DIR)
	cd engines/osint-scout && go build -o ../../$(OSINT_BIN) ./cmd/osint-scout
	cd engines/hash-audit && go build -o ../../$(HASH_BIN) ./cmd/hash-audit
	@echo "Built $(OSINT_BIN), $(HASH_BIN)"

install: build
	@mkdir -p $(INSTALL_DIR)
	@printf '#!/usr/bin/env bash\nPYTHONPATH="%s" exec python3 -m cli.main "$$@"\n' "$(REPO_DIR)" > "$(INSTALL_DIR)/ctfkit"
	@printf '#!/usr/bin/env bash\nPYTHONPATH="%s" exec python3 -m cli.main osint "$$@"\n' "$(REPO_DIR)" > "$(INSTALL_DIR)/osint"
	@printf '#!/usr/bin/env bash\nPYTHONPATH="%s" exec python3 -m cli.main hash "$$@"\n' "$(REPO_DIR)" > "$(INSTALL_DIR)/hashaudit"
	@chmod +x "$(INSTALL_DIR)/ctfkit" "$(INSTALL_DIR)/osint" "$(INSTALL_DIR)/hashaudit"
	@echo "Installed commands: ctfkit, osint, hashaudit -> $(INSTALL_DIR)"

uninstall:
	rm -f "$(INSTALL_DIR)/ctfkit" "$(INSTALL_DIR)/osint" "$(INSTALL_DIR)/hashaudit"
	@echo "Removed ctfkit, osint, and hashaudit from $(INSTALL_DIR)"

test: test-go test-py

test-go:
	cd engines/osint-scout && go test -v ./...
	cd engines/hash-audit && go test -v ./...

test-py:
	python3 -m unittest discover -s cli/tests -v

sites: build
	python3 -m cli.main osint sites

clean:
	rm -rf $(BIN_DIR)
