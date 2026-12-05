.PHONY: build install uninstall test test-go test-py clean sites

REPO_DIR := $(CURDIR)
BIN_DIR := bin
OSINT_BIN := $(BIN_DIR)/osint-scout
INSTALL_DIR := $(HOME)/.local/bin

build:
	@mkdir -p $(BIN_DIR)
	cd engines/osint-scout && go build -o ../../$(OSINT_BIN) ./cmd/osint-scout
	@echo "Built $(OSINT_BIN)"

install: build
	@mkdir -p $(INSTALL_DIR)
	@printf '#!/usr/bin/env bash\nPYTHONPATH="%s" exec python3 -m cli.main "$$@"\n' "$(REPO_DIR)" > "$(INSTALL_DIR)/ctfkit"
	@printf '#!/usr/bin/env bash\nPYTHONPATH="%s" exec python3 -m cli.main osint "$$@"\n' "$(REPO_DIR)" > "$(INSTALL_DIR)/osint"
	@chmod +x "$(INSTALL_DIR)/ctfkit" "$(INSTALL_DIR)/osint"
	@echo "Installed commands: ctfkit, osint -> $(INSTALL_DIR)"

uninstall:
	rm -f "$(INSTALL_DIR)/ctfkit" "$(INSTALL_DIR)/osint"
	@echo "Removed ctfkit and osint from $(INSTALL_DIR)"

test: test-go test-py

test-go:
	cd engines/osint-scout && go test -v ./...

test-py:
	python3 -m unittest discover -s cli/tests -v

sites: build
	python3 -m cli.main osint sites

clean:
	rm -rf $(BIN_DIR)
