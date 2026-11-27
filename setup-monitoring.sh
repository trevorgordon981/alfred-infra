#!/usr/bin/env bash
# setup-monitoring.sh — Install system metrics exporters across the cluster
#
# Security guarantees:
#   - Binds exporters ONLY to validated private/Tailscale/loopback IPv4 addresses
#     (never wildcard listeners on 0.0.0.0, ::, or unspecified Docker host IPs).
#   - Verifies official SHA-256 checksums for node_exporter release archives
#     before extracting or installing binaries.
#   - Pins the NVIDIA DCGM exporter container image by immutable SHA-256 digest.
#   - Verifies actual listening socket scope (ss on Linux, lsof on macOS) as a
#     mandatory postcondition after starting each exporter.
#
# Required env vars:
#   SPARK_A_HOST   — e.g. "user@100.x.y.z"
#   SPARK_B_HOST   — e.g. "user@100.x.y.z"
#   STUDIO_HOST    — e.g. "user@100.x.y.z"
#   SPARK_A_IP     — Private/Tailscale bind IP for Spark A (e.g. 100.64.0.1)
#   SPARK_B_IP     — Private/Tailscale bind IP for Spark B (e.g. 100.64.0.2)
#   STUDIO_IP      — Private/Tailscale bind IP for Mac Studio (e.g. 100.64.0.3)
#
# Usage:
#   ./setup-monitoring.sh                # interactive install across machines
#   ./setup-monitoring.sh --check-policy # validate bind IPs, digests, and exit 0

set -euo pipefail

NODE_EXPORTER_VERSION="1.8.2"
NODE_EXPORTER_SHA256_AMD64="6809dd0b3ec45fd6e992c19071d6b5253aed3ead7bf0686885a51d85c6643c66"
NODE_EXPORTER_SHA256_ARM64="627382b9723c642411c33f48861134ebe893e70a63bcc8b3fc0619cd0bfac4be"

# Multi-arch manifest list digest verified against nvcr.io/v2/nvidia/k8s/dcgm-exporter
DCGM_IMAGE="${DCGM_IMAGE:-nvcr.io/nvidia/k8s/dcgm-exporter:3.3.9-3.6.1-ubuntu22.04@sha256:3d4e0dfa5fc4d7d12689d29fc6b56cd6c610750e8d187a393882e341fbba6c12}"

validate_private_bind_ip() {
    local ip=${1:-}
    local label=${2:-bind_ip}
    if [[ -z "$ip" ]]; then
        echo "ERROR: $label is empty; wildcard bindings are forbidden" >&2
        return 1
    fi
    if [[ "$ip" == "0.0.0.0" || "$ip" == "::" || "$ip" == "*" ]]; then
        echo "ERROR: $label cannot be a wildcard address ($ip)" >&2
        return 1
    fi
    if [[ ! "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
        echo "ERROR: $label must be a private/Tailscale/loopback IPv4 address (got: $ip)" >&2
        return 1
    fi
    local o1=${BASH_REMATCH[1]} o2=${BASH_REMATCH[2]} o3=${BASH_REMATCH[3]} o4=${BASH_REMATCH[4]}
    if (( o1 > 255 || o2 > 255 || o3 > 255 || o4 > 255 )); then
        echo "ERROR: $label has out-of-range IPv4 octet: $ip" >&2
        return 1
    fi
    # Allow RFC1918 (10/8, 172.16/12, 192.168/16), Tailscale CGNAT (100.64/10), or loopback (127/8).
    if (( o1 == 127 || o1 == 10 )) \
        || (( o1 == 100 && o2 >= 64 && o2 <= 127 )) \
        || (( o1 == 172 && o2 >= 16 && o2 <= 31 )) \
        || (( o1 == 192 && o2 == 168 )); then
        return 0
    fi
    echo "ERROR: $label ($ip) is not a private/Tailscale/loopback IPv4 address" >&2
    return 1
}

validate_pinned_image() {
    local image=${1:-}
    if [[ ! "$image" =~ @sha256:[0-9a-f]{64}$ ]]; then
        echo "ERROR: container image must be pinned by immutable @sha256 digest (got: $image)" >&2
        return 1
    fi
    return 0
}

expected_node_exporter_sha256() {
    local ne_arch=$1
    case "$ne_arch" in
        linux-amd64) printf '%s\n' "$NODE_EXPORTER_SHA256_AMD64" ;;
        linux-arm64) printf '%s\n' "$NODE_EXPORTER_SHA256_ARM64" ;;
        *)
            echo "ERROR: unsupported node_exporter architecture: $ne_arch" >&2
            return 1
            ;;
    esac
}

verify_linux_socket_scope() {
    # Inspect ss -tln output passed on stdin for a given bind IP and port.
    local bind_ip=$1 port=$2
    local ss_output
    ss_output=$(cat)
    local port_lines
    port_lines=$(printf '%s\n' "$ss_output" | grep -E ":${port}([[:space:]]|$)" || true)
    if [[ -z "$port_lines" ]]; then
        echo "ERROR: no listener found on ${bind_ip}:${port}" >&2
        return 1
    fi
    if printf '%s\n' "$port_lines" | grep -Eq "(0\.0\.0\.0|\*|\[::\]|::):${port}([[:space:]]|$)"; then
        echo "ERROR: wildcard listener detected on port ${port}; expected ${bind_ip}:${port}" >&2
        return 1
    fi
    if ! printf '%s\n' "$port_lines" | grep -Fq "${bind_ip}:${port}"; then
        echo "ERROR: listener on port ${port} is not bound to expected ${bind_ip}:${port}" >&2
        return 1
    fi
    return 0
}

verify_macos_socket_scope() {
    # Inspect lsof -iTCP -sTCP:LISTEN -nP output passed on stdin for bind IP and port.
    local bind_ip=$1 port=$2
    local lsof_output
    lsof_output=$(cat)
    local port_lines
    port_lines=$(printf '%s\n' "$lsof_output" | grep -E ":${port}([[:space:]]|\()" || true)
    if [[ -z "$port_lines" ]]; then
        echo "ERROR: no macOS listener found on ${bind_ip}:${port}" >&2
        return 1
    fi
    if printf '%s\n' "$port_lines" | grep -Eq "(\*|0\.0\.0\.0|\[::\]):${port}([[:space:]]|\()"; then
        echo "ERROR: wildcard macOS listener detected on port ${port}; expected ${bind_ip}:${port}" >&2
        return 1
    fi
    if ! printf '%s\n' "$port_lines" | grep -Fq "${bind_ip}:${port}"; then
        echo "ERROR: macOS listener on port ${port} is not bound to expected ${bind_ip}:${port}" >&2
        return 1
    fi
    return 0
}

# =============================================================================
# SPARK SETUP (Linux GPU nodes)
# =============================================================================
install_spark_exporters() {
    local HOST=$1
    local BIND_IP=$2

    validate_private_bind_ip "$BIND_IP" "SPARK bind IP"
    validate_pinned_image "$DCGM_IMAGE"

    echo "=== Installing exporters on $HOST (bound to $BIND_IP) ==="

    ssh "$HOST" bash -s -- \
        "$BIND_IP" \
        "$NODE_EXPORTER_VERSION" \
        "$NODE_EXPORTER_SHA256_AMD64" \
        "$NODE_EXPORTER_SHA256_ARM64" \
        "$DCGM_IMAGE" << 'REMOTE_SCRIPT'
set -euo pipefail

BIND_IP=$1
NE_VERSION=$2
SHA_AMD64=$3
SHA_ARM64=$4
DCGM_IMAGE=$5

# --- node_exporter (digest-verified binary install) ---
if ! command -v node_exporter &>/dev/null && [ ! -f /usr/local/bin/node_exporter ]; then
    echo "Installing node_exporter v${NE_VERSION}..."
    WORK_DIR=$(mktemp -d)
    trap 'rm -rf -- "$WORK_DIR"' EXIT
    cd "$WORK_DIR"
    ARCH=$(uname -m)
    case "$ARCH" in
        aarch64|arm64)
            NE_ARCH="linux-arm64"
            EXPECTED_SHA="$SHA_ARM64"
            ;;
        x86_64|amd64)
            NE_ARCH="linux-amd64"
            EXPECTED_SHA="$SHA_AMD64"
            ;;
        *)
            echo "ERROR: unsupported architecture: $ARCH" >&2
            exit 1
            ;;
    esac
    TARBALL="node_exporter-${NE_VERSION}.${NE_ARCH}.tar.gz"
    curl -fsSLO "https://github.com/prometheus/node_exporter/releases/download/v${NE_VERSION}/${TARBALL}"
    printf '%s  %s\n' "$EXPECTED_SHA" "$TARBALL" | sha256sum -c -
    tar xzf "$TARBALL"
    sudo install -m 0755 "node_exporter-${NE_VERSION}.${NE_ARCH}/node_exporter" /usr/local/bin/node_exporter
    echo "node_exporter installed and checksum-verified."
else
    echo "node_exporter already installed."
fi

# --- systemd service for node_exporter (strictly bound to private BIND_IP) ---
sudo tee /etc/systemd/system/node_exporter.service > /dev/null << SVC
[Unit]
Description=Prometheus Node Exporter
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/node_exporter \\
    --web.listen-address=${BIND_IP}:9100 \\
    --collector.filesystem.mount-points-exclude="^/(sys|proc|dev|host|etc)(\$\$|/)"
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
SVC
sudo systemctl daemon-reload
sudo systemctl enable --now node_exporter
sudo systemctl restart node_exporter
echo "node_exporter service active on ${BIND_IP}:9100."

# --- DCGM exporter for NVIDIA GPU metrics (digest-pinned, private bind IP) ---
DCGM_RUNNING=0
if command -v docker &>/dev/null; then
    if docker ps -a --format '{{.Names}}' | grep -qx dcgm-exporter 2>/dev/null; then
        docker rm -f dcgm-exporter >/dev/null
    fi
    echo "Starting pinned dcgm-exporter container on ${BIND_IP}:9400..."
    if docker run -d --restart=always \
        --name dcgm-exporter \
        --gpus all \
        -p "${BIND_IP}:9400:9400" \
        "$DCGM_IMAGE"; then
        DCGM_RUNNING=1
    else
        echo "DCGM container failed. Falling back to nvidia-smi textfile collector..."
        sudo mkdir -p /var/lib/node_exporter/textfile_collector
        sudo tee /usr/local/bin/nvidia-smi-collector.sh > /dev/null << 'NVSCRIPT'
#!/bin/bash
set -euo pipefail
OUTPUT="/var/lib/node_exporter/textfile_collector/gpu.prom"
nvidia-smi --query-gpu=index,temperature.gpu,utilization.gpu,memory.used,memory.total,power.draw,clocks.sm \
    --format=csv,noheader,nounits | while IFS=', ' read -r idx temp util mem_used mem_total power clk; do
    echo "nvidia_gpu_temperature_celsius{gpu=\"$idx\"} $temp"
    echo "nvidia_gpu_utilization_percent{gpu=\"$idx\"} $util"
    echo "nvidia_gpu_memory_used_bytes{gpu=\"$idx\"} $((mem_used * 1048576))"
    echo "nvidia_gpu_memory_total_bytes{gpu=\"$idx\"} $((mem_total * 1048576))"
    echo "nvidia_gpu_power_draw_watts{gpu=\"$idx\"} $power"
    echo "nvidia_gpu_clock_mhz{gpu=\"$idx\"} $clk"
done > "$OUTPUT.tmp" && mv "$OUTPUT.tmp" "$OUTPUT"
NVSCRIPT
        sudo chmod 755 /usr/local/bin/nvidia-smi-collector.sh
        (crontab -l 2>/dev/null | grep -v '/usr/local/bin/nvidia-smi-collector.sh'; echo "* * * * * /usr/local/bin/nvidia-smi-collector.sh") | crontab -
        /usr/local/bin/nvidia-smi-collector.sh
        sudo sed -i "s|ExecStart=.*|ExecStart=/usr/local/bin/node_exporter --web.listen-address=${BIND_IP}:9100 --collector.textfile.directory=/var/lib/node_exporter/textfile_collector --collector.filesystem.mount-points-exclude=\"^/(sys\\\\|proc\\\\|dev\\\\|host\\\\|etc)(\$\$\\\\|/)\"|" /etc/systemd/system/node_exporter.service
        sudo systemctl daemon-reload
        sudo systemctl restart node_exporter
        echo "Fallback nvidia-smi textfile collector configured on ${BIND_IP}:9100."
    fi
else
    echo "WARNING: Docker not available. Skipping DCGM exporter."
fi

# --- Verified postcondition: actual socket scope must not be wildcard ---
sleep 1
verify_port_scope() {
    local port=$1
    local lines
    lines=$(ss -tlnH | grep -E ":${port}([[:space:]]|$)" || true)
    if [ -z "$lines" ]; then
        echo "ERROR: postcondition failed — no listener on ${BIND_IP}:${port}" >&2
        exit 1
    fi
    if printf '%s\n' "$lines" | grep -Eq "(0\.0\.0\.0|\*|\[::\]|::):${port}([[:space:]]|$)"; then
        echo "ERROR: postcondition failed — wildcard listener exposed on port ${port}" >&2
        exit 1
    fi
    if ! printf '%s\n' "$lines" | grep -Fq "${BIND_IP}:${port}"; then
        echo "ERROR: postcondition failed — port ${port} not bound to ${BIND_IP}" >&2
        exit 1
    fi
}

verify_port_scope 9100
if [ "$DCGM_RUNNING" -eq 1 ]; then
    verify_port_scope 9400
fi

echo "=== Spark exporter setup & socket scope verified on ${BIND_IP} ==="
REMOTE_SCRIPT
}

# =============================================================================
# MAC STUDIO SETUP (macOS — Apple Silicon)
# =============================================================================
install_mac_studio_exporter() {
    local BIND_IP=$1
    validate_private_bind_ip "$BIND_IP" "STUDIO_IP"

    echo "=== Installing node_exporter on Mac Studio (bound to $BIND_IP) ==="

    ssh "$STUDIO_HOST" bash -s -- "$BIND_IP" << 'REMOTE_SCRIPT'
set -euo pipefail

BIND_IP=$1

# Use Homebrew on macOS
if ! command -v node_exporter &>/dev/null; then
    if command -v brew &>/dev/null; then
        brew install node_exporter
    else
        echo "ERROR: Homebrew not found. Install manually." >&2
        exit 1
    fi
fi

# Create/update launchd plist for node_exporter bound strictly to private BIND_IP
PLIST="$HOME/Library/LaunchAgents/com.prometheus.node_exporter.plist"
mkdir -p "$(dirname "$PLIST")"
NE_PATH=$(command -v node_exporter)
cat > "$PLIST" << PLISTEOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.prometheus.node_exporter</string>
    <key>ProgramArguments</key>
    <array>
        <string>${NE_PATH}</string>
        <string>--web.listen-address=${BIND_IP}:9100</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/tmp/node_exporter.log</string>
    <key>StandardErrorPath</key>
    <string>/tmp/node_exporter.err</string>
</dict>
</plist>
PLISTEOF
launchctl unload "$PLIST" 2>/dev/null || true
launchctl load "$PLIST"
echo "node_exporter launchd service active on ${BIND_IP}:9100."

# --- Verified postcondition: macOS socket scope must be private BIND_IP only ---
sleep 1
LINES=$(lsof -iTCP:9100 -sTCP:LISTEN -nP 2>/dev/null || true)
if [ -z "$LINES" ]; then
    echo "ERROR: postcondition failed — no macOS listener found on ${BIND_IP}:9100" >&2
    exit 1
fi
if printf '%s\n' "$LINES" | grep -Eq "(\*|0\.0\.0\.0|\[::\]):9100([[:space:]]|\()"; then
    echo "ERROR: postcondition failed — wildcard macOS listener exposed on :9100" >&2
    exit 1
fi
if ! printf '%s\n' "$LINES" | grep -Fq "${BIND_IP}:9100"; then
    echo "ERROR: postcondition failed — macOS node_exporter not bound to ${BIND_IP}:9100" >&2
    exit 1
fi

echo "=== Mac Studio exporter setup & socket scope verified on ${BIND_IP}:9100 ==="
REMOTE_SCRIPT
}

validate_policy() {
    validate_private_bind_ip "${SPARK_A_IP:-}" "SPARK_A_IP"
    validate_private_bind_ip "${SPARK_B_IP:-}" "SPARK_B_IP"
    validate_private_bind_ip "${STUDIO_IP:-}" "STUDIO_IP"
    validate_pinned_image "$DCGM_IMAGE"
    expected_node_exporter_sha256 "linux-amd64" >/dev/null
    expected_node_exporter_sha256 "linux-arm64" >/dev/null
}

# Allow unit tests to source helper functions without executing main().
if [[ "${SETUP_MONITORING_LIB_ONLY:-0}" == "1" ]]; then
    return 0 2>/dev/null || exit 0
fi

# =============================================================================
# MAIN
# =============================================================================
SPARK_A_HOST="${SPARK_A_HOST:?set SPARK_A_HOST, e.g. user@100.x.y.z}"
SPARK_B_HOST="${SPARK_B_HOST:?set SPARK_B_HOST, e.g. user@100.x.y.z}"
STUDIO_HOST="${STUDIO_HOST:?set STUDIO_HOST, e.g. user@100.x.y.z}"
SPARK_A_IP="${SPARK_A_IP:?set SPARK_A_IP to the private/Tailscale bind IP of Spark A}"
SPARK_B_IP="${SPARK_B_IP:?set SPARK_B_IP to the private/Tailscale bind IP of Spark B}"
STUDIO_IP="${STUDIO_IP:?set STUDIO_IP to the private/Tailscale bind IP of Mac Studio}"

validate_policy

if [[ "${1:-}" == "--check-policy" ]]; then
    echo "policy_status=ok spark_a=${SPARK_A_IP} spark_b=${SPARK_B_IP} studio=${STUDIO_IP} dcgm=${DCGM_IMAGE}"
    exit 0
fi
if [[ $# -gt 0 ]]; then
    echo "Usage: $0 [--check-policy]" >&2
    exit 2
fi

echo "Infrastructure Monitoring Setup"
echo "================================"
echo ""
echo "This will install Prometheus exporters bound strictly to private/Tailscale IPs."
echo "Prerequisite: Passwordless SSH from this machine to all targets."
echo ""
read -p "Install on Spark A (${SPARK_A_HOST} -> ${SPARK_A_IP})? (y/n) " -n 1 -r; echo
[[ $REPLY =~ ^[Yy]$ ]] && install_spark_exporters "$SPARK_A_HOST" "$SPARK_A_IP"

read -p "Install on Spark B (${SPARK_B_HOST} -> ${SPARK_B_IP})? (y/n) " -n 1 -r; echo
[[ $REPLY =~ ^[Yy]$ ]] && install_spark_exporters "$SPARK_B_HOST" "$SPARK_B_IP"

read -p "Install on Mac Studio (${STUDIO_HOST} -> ${STUDIO_IP})? (y/n) " -n 1 -r; echo
[[ $REPLY =~ ^[Yy]$ ]] && install_mac_studio_exporter "$STUDIO_IP"

echo ""
echo "=== Next Steps ==="
echo "Add scrape targets to your Prometheus config (e.g. ~/alfred-otel/prometheus.yml):"
echo "See the prometheus-scrape-config.yml file for the snippet to add."
