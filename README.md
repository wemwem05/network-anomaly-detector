# Network Anomaly Detector

A real-time network traffic monitor that captures packets, aggregates them into flows, classifies each flow using a RandomForest model, and displays results in a live terminal dashboard.

```
  capture        aggregation       inference          UI
  (libpcap)      (flow table)      (RandomForest)     (ncurses)
 ┌─────────┐    ┌─────────────┐   ┌───────────┐    ┌──────────┐
 │ packets │───>│   flows     │──>│ classify  │───>│dashboard │
 └─────────┘    └─────────────┘   └───────────┘    └──────────┘
     queue1          queue2            queue3
    10,000          1,000             1,000
```

Four threads connected by bounded, backpressure-applying queues. Each thread owns its state privately. The only shared data is the queues themselves.

## What it detects

Trained on the [CIC-IDS-2017](https://www.unb.ca/cic/datasets/ids-2017.html) dataset (2.8M labeled network flows):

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

# Run tests
cd build && ctest

# Run with the trained model (requires sudo for packet capture)
sudo ./build/detector --model ml_training/models/model_weights.json

# Press 'q' to quit, or Ctrl-C
```

### Command-line flags

| Flag | Description |
|---|---|
| `--model <path>` | Load a trained model from JSON. Without this, uses a built-in toy model. |
| `--interface <name>` | Capture on a specific network interface (e.g. `en0`, `eth0`). Without this, auto-detects the first active non-loopback interface. |
| `--debug` | Skip the ncurses dashboard and print classifications to stdout. Useful for piping to log files or validating the model. Also reduces flow timeout to 5 seconds. |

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
  bounded_queue.h       # Thread-safe bounded blocking queue (SPSC/MPSC)
  feature_extractor.h   # FlowStats -> 83-feature vector
  random_forest.h       # Decision tree + random forest inference engine
  toy_model.h           # Hardcoded 3-tree model for development
  model_loader.h        # Load trained model from JSON
  dashboard.h           # ncurses terminal UI
  nlohmann_json.hpp     # JSON parser (third-party, single header)

src/
  main.cpp              # 4-thread pipeline, argument parsing, shutdown
  packet_parser.cpp     # Ethernet/IP/TCP/UDP packet parsing
  flow_table.cpp        # Flow table implementation
  sharded_flow_table.cpp
  dashboard.cpp         # ncurses rendering (header, flow table, alerts)

tests/                  # 73 Google Test cases
  test_packet_parser.cpp
  test_flow_table.cpp
  test_sharded_flow_table.cpp
  test_bounded_queue.cpp
  test_random_forest.cpp
  test_dashboard.cpp

ml_training/
  train_and_export.py         # Train RandomForest, export to JSON
  feature_extractor_names.py  # Feature name list (shared with C++)
  models/
    model_weights.json        # Trained model (100 trees, 376K nodes, 25MB)
  datasets/
    CIC-IDS-2017/             # Training data (not included, download separately)

scripts/
  generate_traffic.sh   # Generate demo traffic patterns
```

## How the model works

The RandomForest is a collection of 100 decision trees. Each tree is a flat array of nodes stored contiguously in memory for cache-friendly traversal. Inference is a simple while loop per tree: start at the root, compare one feature against a threshold, go left or right, repeat until you hit a leaf. No matrix math, no GPU, no external ML libraries.

The 83 features are extracted from flow-level statistics: packet counts, byte counts, inter-arrival times, TCP flags, window sizes, and derived ratios. These match the feature set from the [aRGus NDR project](https://github.com/alonsoir/argus).

Training is done in Python with scikit-learn. The export script (`train_and_export.py`) converts scikit-learn's internal tree representation into a JSON format that the C++ loader reads at startup. This separation means you can retrain the model without recompiling the detector.

## Retraining the model

1. Download the [CIC-IDS-2017 dataset](https://www.unb.ca/cic/datasets/ids-2017.html) into `ml_training/datasets/CIC-IDS-2017/MachineLearningCVE/`
2. Install Python dependencies: `pip install scikit-learn pandas numpy`
3. Run: `python3 ml_training/train_and_export.py`
4. Output: `ml_training/models/model_weights.json`

## Limitations

- **Lab-trained model**: The CIC-IDS-2017 dataset was generated in a controlled lab. Real-world traffic patterns may differ. For production use, retrain on traffic from your own network.
- **IPv4 only**: IPv6 packets are captured but not parsed (dropped at the parser stage).
- **Encrypted content is opaque**: The model classifies based on packet sizes, timing, and TCP flags — not payload content. It cannot inspect encrypted traffic but can detect anomalous patterns in the metadata.
- **30-second flow timeout**: Flows must expire before they are classified. Long-lived connections (SSH sessions, WebSockets) are only classified when idle for 30 seconds.

## License

[MIT](LICENSE)
