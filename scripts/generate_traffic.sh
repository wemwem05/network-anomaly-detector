#!/bin/bash
#
# generate_traffic.sh — Generate interesting traffic for the dashboard demo.
#
# Run this in a SECOND terminal while the detector is running:
#   Terminal 1: sudo ./build/detector --model ml_training/models/model_weights.json
#   Terminal 2: bash scripts/generate_traffic.sh
#
# We just craft patterns that look like different traffic classes.

set -e

echo "=== Network Anomaly Detector — Traffic Generator ==="
echo ""
echo "This generates traffic patterns for ~2 minutes."
echo "Watch the dashboard in the other terminal."
echo ""

echo "[0:00] Phase 1: Normal web traffic (HTTPS requests)..."
for i in $(seq 1 10); do
    curl -s -o /dev/null https://httpbin.org/get &
    curl -s -o /dev/null https://example.com &
    curl -s -o /dev/null https://www.google.com/robots.txt &
    sleep 2
done
wait
echo "  Done. You should see flows labeled 'normal'."

echo ""
echo "[0:30] Phase 2: Rapid connection attempts (port-scan pattern)..."
TARGET="scanme.nmap.org" 
for port in 21 22 23 25 53 80 110 143 443 445 993 995 3306 3389 5432 5900 6379 8080 8443 9090; do
    (echo "" | nc -w 1 "$TARGET" "$port" 2>/dev/null) &
done
wait
for port in $(seq 1024 1074); do
    (echo "" | nc -w 1 "$TARGET" "$port" 2>/dev/null) &
done
wait
echo "  Done. Look for 'port_scan' labels in the flow table."
echo ""
echo "[1:00] Phase 3: Large download (exfiltration-like pattern)..."
curl -s -o /dev/null https://speed.hetzner.de/100MB.bin &
BIGDL_PID=$!
echo "  Downloading 100MB file in background..."
sleep 15

echo ""
echo "[1:15] Phase 4: Rapid repeated requests (DDoS-like pattern)..."
for i in $(seq 1 100); do
    curl -s -o /dev/null "https://httpbin.org/status/200" &
    if (( i % 20 == 0 )); then
        wait  
    fi
done
wait
echo "  Done. Watch for 'ddos' labels."
echo ""
echo "[1:45] Phase 5: DNS lookups (UDP traffic)..."
for domain in google.com facebook.com twitter.com github.com \
              amazon.com netflix.com reddit.com stackoverflow.com \
              microsoft.com apple.com cloudflare.com; do
    dig +short "$domain" > /dev/null 2>&1 &
    dig +short AAAA "$domain" > /dev/null 2>&1 &
done
wait
echo "  Done."
echo ""
echo "[2:00] Waiting for large download to finish..."
wait $BIGDL_PID 2>/dev/null
echo ""
echo "=== Traffic generation complete ==="
echo ""
echo "Flows take up to 30 seconds to appear in the dashboard"
echo "(that's the flow expiration timeout).  Wait a moment"
echo "and you should see all traffic types in the flow table."
echo ""
echo "Press 'q' in the detector terminal to exit, or Ctrl-C."