.PHONY: build test test-go test-py clean sites

BIN_DIR := bin
OSINT_BIN := $(BIN_DIR)/osint-scout

build:
	@mkdir -p $(BIN_DIR)
	cd engines/osint-scout && go build -o ../../$(OSINT_BIN) ./cmd/osint-scout
	@echo "Built $(OSINT_BIN)"

test: test-go test-py

test-go:
	cd engines/osint-scout && go test -v ./...

test-py:
	python3 -m unittest discover -s cli/tests -v

sites: build
	python3 -m cli.main osint sites

clean:
	rm -rf $(BIN_DIR)
