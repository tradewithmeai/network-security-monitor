#!/bin/bash
# NSM Linux Setup Script
# For Chromebook (Crostini) or any Debian/Ubuntu-based system
# Installs dependencies, builds the binary, and sets capture permissions.

set -e

echo "=== Network Security Monitor - Linux Setup ==="
echo

# Check for root (not needed for setup, but warn about capture)
if [ "$(id -u)" -eq 0 ]; then
    echo "Warning: Don't run this script as root. It will use sudo where needed."
    exit 1
fi

# 1. Install system dependencies
echo "[1/4] Installing system dependencies..."
sudo apt-get update -qq
sudo apt-get install -y -qq build-essential pkg-config libpcap-dev

# 2. Install Rust if not present
if ! command -v rustc &> /dev/null; then
    echo "[2/4] Installing Rust toolchain..."
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
    source "$HOME/.cargo/env"
else
    echo "[2/4] Rust already installed ($(rustc --version))"
fi

# 3. Build release binary
echo "[3/4] Building release binary (this may take a few minutes)..."
cargo build --release

# 4. Set capture permissions (so you don't need sudo to run)
echo "[4/4] Setting network capture permissions..."
sudo setcap cap_net_raw,cap_net_admin=eip target/release/nsm

echo
echo "=== Setup complete ==="
echo
echo "Usage:"
echo "  # List available network interfaces"
echo "  ./target/release/nsm devices"
echo
echo "  # Run the monitor (uses default interface)"
echo "  ./target/release/nsm"
echo
echo "  # Run on a specific interface (e.g. your TAP adapter)"
echo "  ./target/release/nsm run --device eth0"
echo
echo "  # The web dashboard will be at http://localhost:8080"
echo
echo "TAP Setup:"
echo "  1. Connect the passive TAP between your router and switch"
echo "  2. Connect the TAP's monitor port to a USB Ethernet adapter"
echo "  3. Share the USB adapter with Linux (ChromeOS Settings > Linux > USB)"
echo "  4. Run: ./target/release/nsm devices  (to find the adapter name)"
echo "  5. Update config.toml with the adapter name under [capture] device"
echo "  6. Run: ./target/release/nsm"
