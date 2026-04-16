# Network Anomaly Detector

A real-time network traffic monitor that captures packets, aggregates them into flows, and classifies each flow using a dual-layer detection system: an unsupervised baseline that learns your network's normal behavior, and an optional RandomForest classifier that identifies specific attack types.

```
  capture        aggregation       inference          UI
  (libpcap)      (flow table)      (baseline+forest)  (ncurses)
 ┌─────────┐    ┌─────────────┐   ┌───────────┐    ┌──────────┐
 │ packets │───>│   flows     │──>│ classify  │───>│dashboard │
 └─────────┘    └─────────────┘   └───────────┘    └──────────┘
     queue1          queue2            queue3
    10,000          1,000             1,000
```

Four threads connected by bounded, backpressure-applying queues. Each thread owns its state privately. The only shared data is the queues themselves.

## How detection works

**Baseline (primary):** During a learning phase, the detector observes normal traffic and builds a statistical profile — per-feature mean and standard deviation across 83 flow-level features. At detection time, each flow is scored by computing z-scores against this profile. Flows that deviate significantly (top-10 z-score average exceeds the threshold) are flagged as anomalies.

**RandomForest (secondary):** When a baseline flags a flow as anomalous and a trained model is loaded, the RandomForest identifies the specific attack type (DDoS, port scan, brute force, etc.). If the forest doesn't recognize the pattern, the flow is labeled as a generic "anomaly."

This dual approach means the detector adapts to any network — it doesn't rely solely on lab-generated attack signatures.

## What it detects

The RandomForest is trained on the [CIC-IDS-2017](https://www.unb.ca/cic/datasets/ids-2017.html) dataset (2.8M labeled network flows):

| Class | Description | Test accuracy |
|---|---|---|
| normal | Legitimate traffic | 99.9% |
| ddos | Denial-of-service floods | 99.8% |
| port_scan | Reconnaissance scanning | 99.7% |
| brute_force | SSH/FTP credential attacks | 99.6% |
| web_attack | SQL injection, XSS, brute force | 95.0% |
| bot | Command-and-control traffic | 62.5% |
| infiltration | Lateral movement / exploitation | 100%* |

*\*Only 9 test samples — not statistically significant.*

Overall accuracy: **99.85%** (100 trees, max depth 20).

The baseline detector catches anomalies that don't match any known attack pattern — anything that deviates from what your specific network normally does.

## Requirements

- macOS or Linux
- C++20 compiler (Clang 14+ or GCC 11+)
- CMake 3.20+
- libpcap (ships with macOS; `sudo apt install libpcap-dev` on Ubuntu)
- ncurses (ships with macOS; `sudo apt install libncurses-dev` on Ubuntu)

Python 3.8+ with scikit-learn, pandas, numpy — only needed if you want to retrain the model. Not required to run the detector.

## Build and run

```bash
# Build
cmake -B build
cmake --build build
```

### Step 1: Learn your network

Run during normal activity to build a baseline profile:

```bash
sudo ./build/detector --learn 300                           # 5 minutes
sudo ./build/detector --learn 1800                          # 30 minutes (recommended)
sudo ./build/detector --learn 300 --baseline my_profile.json  # custom output path
```

Longer learning periods capture more diverse traffic patterns and reduce false positives.

### Step 2: Detect anomalies

```bash
# Baseline only
sudo ./build/detector --baseline baseline.json

# Baseline + RandomForest for attack-type identification
sudo ./build/detector --baseline baseline.json --model ml_training/models/model_weights.json

# Press 'q' to quit, or Ctrl-C
```

### Tuning sensitivity

The `--threshold` flag controls how many standard deviations from normal a flow must be to trigger an alert (default: 3.0):

```bash
sudo ./build/detector --baseline baseline.json --threshold 2.0   # more sensitive
sudo ./build/detector --baseline baseline.json --threshold 5.0   # fewer false positives
```

You can change the threshold without re-learning.

### Command-line flags

| Flag | Description |
|---|---|
| `--learn <seconds>` | Learn mode: observe normal traffic for the given duration, save a baseline profile, then exit. |
| `--baseline <path>` | Load a baseline profile for anomaly detection. |
| `--model <path>` | Load a trained RandomForest model from JSON. Acts as a second-layer classifier when used with `--baseline`. |
| `--threshold <float>` | Z-score threshold for anomaly detection (default: 3.0). Only used during detection, not learning. |
| `--interface <name>` | Capture on a specific network interface (e.g. `en0`, `eth0`). Without this, auto-detects the first active non-loopback interface. |
| `--debug` | Skip the ncurses dashboard and print classifications to stdout. Also reduces flow timeout to 5 seconds. |

### Generate demo traffic

While the detector is running in one terminal, run the traffic generation script in another:

```bash
bash scripts/generate_traffic.sh
```

This produces a mix of normal HTTPS requests, port-scan-like rapid connections, a large download, and burst traffic over ~2 minutes.

## Project structure

```
include/
  packet_parser.h       # Parse raw packets into 5-tuple + TCP fields
  flow.h                # FlowKey, FlowStats, bidirectional tracking
  flow_table.h          # Hash map of active flows with expiration
  sharded_flow_table.h  # Lock-per-shard concurrent flow table
  bounded_queue.h       # Thread-safe bounded blocking queue
  feature_extractor.h   # FlowStats -> 83-feature vector
  random_forest.h       # Decision tree + random forest inference engine
  toy_model.h           # Hardcoded 3-tree model for development
  model_loader.h        # Load trained model from JSON
  baseline_model.h      # Unsupervised anomaly scorer (z-score based)
  baseline_builder.h    # Online learning with Welford's algorithm
  dashboard.h           # ncurses terminal UI
  nlohmann_json.hpp     # JSON parser (third-party, single header)

src/
  main.cpp              # 4-thread pipeline, argument parsing, shutdown
  packet_parser.cpp     # Ethernet/IP/TCP/UDP packet parsing
  flow_table.cpp        # Flow table implementation
  sharded_flow_table.cpp
  dashboard.cpp         # ncurses rendering (header, flow table, alerts)

ml_training/
  train_and_export.py         # Train RandomForest, export to JSON
  feature_extractor_names.py  # Feature name list (shared with C++)
  models/
    model_weights.json        # Trained model (download from Releases)

scripts/
  generate_traffic.sh   # Generate demo traffic patterns
```

## How the model works

**Baseline:** Uses Welford's online algorithm to compute per-feature mean and standard deviation in a single pass during learning. At detection time, each flow's 83 features are compared against this profile using z-scores. The mean of the top-10 most deviant z-scores becomes the anomaly score.

**RandomForest:** A collection of 100 decision trees. Each tree is a flat array of nodes stored contiguously in memory for cache-friendly traversal. Inference is a simple while loop per tree: start at the root, compare one feature against a threshold, go left or right, repeat until you hit a leaf. No matrix math, no GPU, no external ML libraries.

The 83 features are extracted from flow-level statistics: packet counts, byte counts, inter-arrival times, TCP flags, window sizes, and derived ratios. These match the feature set from the [aRGus NDR project](https://github.com/alonsoir/argus).

Training is done in Python with scikit-learn. The export script (`train_and_export.py`) converts scikit-learn's internal tree representation into a JSON format that the C++ loader reads at startup.

## Retraining the model

1. Download the [CIC-IDS-2017 dataset](https://www.unb.ca/cic/datasets/ids-2017.html) into `ml_training/datasets/CIC-IDS-2017/MachineLearningCVE/`
2. Install Python dependencies: `pip install scikit-learn pandas numpy`
3. Run: `python3 ml_training/train_and_export.py`
4. Output: `ml_training/models/model_weights.json`

## Limitations

- **IPv4 only**: IPv6 packets are captured but not parsed (dropped at the parser stage).
- **Encrypted content is opaque**: The model classifies based on packet sizes, timing, and TCP flags — not payload content. It cannot inspect encrypted traffic but can detect anomalous patterns in the metadata.
- **30-second flow timeout**: Flows must expire before they are classified. Long-lived connections (SSH sessions, WebSockets) are only classified when idle for 30 seconds.
- **Baseline quality depends on learning duration**: Short learning windows (< 5 minutes) may produce false positives. Recommended minimum: 30 minutes of typical activity.
- **Alerts are display-only**: Anomalies appear in the dashboard but are not persisted to disk. Alert logging is planned for a future release.

## License

[MIT](LICENSE)
