BINARY=autohunter
BUILD_DIR=./build
CMD_DIR=./cmd

.PHONY: all build install clean deps tidy

all: deps build

deps:
	go mod tidy
	go mod download

build:
	mkdir -p $(BUILD_DIR)
	go build -ldflags="-s -w" -o $(BUILD_DIR)/$(BINARY) $(CMD_DIR)/main.go
	@echo "Built: $(BUILD_DIR)/$(BINARY)"

install: build
	cp $(BUILD_DIR)/$(BINARY) /usr/local/bin/$(BINARY)
	chmod +x /usr/local/bin/$(BINARY)
	@echo "Installed to /usr/local/bin/$(BINARY)"

clean:
	rm -rf $(BUILD_DIR)

tidy:
	go mod tidy

# Cross-compile for Linux amd64 (common server target)
linux:
	GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" \
		-o $(BUILD_DIR)/$(BINARY)-linux-amd64 $(CMD_DIR)/main.go
	@echo "Built Linux binary: $(BUILD_DIR)/$(BINARY)-linux-amd64"
