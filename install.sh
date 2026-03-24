#!/bin/bash
# ============================================================
# AutoHunter v4.0 — Build & Install Script
# ============================================================
set -e

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

log()  { echo -e "${GREEN}[+]${NC} $*"; }
warn() { echo -e "${YELLOW}[!]${NC} $*"; }
info() { echo -e "${CYAN}[*]${NC} $*"; }

echo -e "${BOLD}============================================================${NC}"
echo -e "${BOLD}  AutoHunter v4.0 — Build & Install${NC}"
echo -e "${BOLD}============================================================${NC}"

# Check Go
if ! command -v go &>/dev/null; then
    warn "Go not installed. Installing Go 1.21..."
    wget -q "https://go.dev/dl/go1.21.6.linux-amd64.tar.gz" -O /tmp/go.tar.gz
    sudo rm -rf /usr/local/go
    sudo tar -C /usr/local -xzf /tmp/go.tar.gz
    export PATH=$PATH:/usr/local/go/bin
    echo 'export PATH=$PATH:/usr/local/go/bin' >> ~/.bashrc
    log "Go installed: $(go version)"
else
    log "Go found: $(go version)"
fi

# Download dependencies
info "Downloading Go dependencies..."
go mod tidy
go mod download
log "Dependencies ready"

# Build
info "Building autohunter binary..."
mkdir -p build
go build -ldflags="-s -w" -o build/autohunter ./cmd/main.go
log "Built: build/autohunter ($(du -sh build/autohunter | cut -f1))"

# Install
info "Installing to /usr/local/bin/autohunter..."
sudo cp build/autohunter /usr/local/bin/autohunter
sudo chmod +x /usr/local/bin/autohunter
log "Installed!"

# Setup config file
CONFIG="$HOME/.autohunter_config"
if [[ ! -f "$CONFIG" ]]; then
    cat > "$CONFIG" << 'CONF'
# AutoHunter secrets — chmod 600 this file, never commit it
GITHUB_TOKEN=""
INTERACTSH_URL=""
CONF
    chmod 600 "$CONFIG"
    log "Created config template: $CONFIG"
    warn "Edit $CONFIG and add your GITHUB_TOKEN and INTERACTSH_URL"
else
    log "Config file already exists: $CONFIG"
fi

echo ""
echo -e "${BOLD}============================================================${NC}"
echo -e "${GREEN}  Build complete!${NC}"
echo -e "${BOLD}============================================================${NC}"
echo ""
echo "  Usage:"
echo "    autohunter <domain>                         # basic scan"
echo "    autohunter <domain> -i <interactsh-url>     # with OOB"
echo "    autohunter -T targets.txt                   # multiple targets"
echo "    autohunter --help                           # all options"
echo ""
echo "  Config file: $CONFIG"
echo "    Add GITHUB_TOKEN and INTERACTSH_URL there"
echo ""
