/*
 * main.cpp — Four-threaded packet capture + flow aggregation +
 *            inference + terminal dashboard.
 *
 * Supports two detection modes:
 *   --learn <seconds>     Learn what "normal" looks like, save baseline profile
 *   --baseline <path>     Load baseline for anomaly detection (primary classifier)
 *   --model <path>        Load RandomForest as second-layer attack identifier
 *   --threshold <float>   Z-score threshold for anomaly (default 3.0)
 *
 * Must be run with sudo.  Ctrl-C to stop.
 */

#include <cstdio>
#include <cstdlib>
#include <csignal>
#include <cstring>
#include <atomic>
#include <thread>
#include <chrono>
#include <utility>
#include <optional>
#include <sys/socket.h>
#include <pcap/pcap.h>

#include "packet_parser.h"
#include "flow.h"
#include "flow_table.h"
#include "bounded_queue.h"
#include "feature_extractor.h"
#include "random_forest.h"
#include "toy_model.h"
#include "model_loader.h"
#include "baseline_model.h"
#include "baseline_builder.h"
#include "dashboard.h"

struct CaptureItem {
    FlowKey    key;
    PacketInfo pkt_info;
};

using ExpiredFlow = std::pair<FlowKey, FlowStats>;

static std::atomic<bool> running{true};

extern "C" void signal_handler(int /*signum*/) {
    running.store(false);
}

static void capture_thread(pcap_t* handle,
                           BoundedQueue<CaptureItem>& queue) {
    struct pcap_pkthdr* header = nullptr;
    const unsigned char* packet = nullptr;
    unsigned long long captured = 0;
    unsigned long long skipped = 0;

    while (running.load()) {
        int result = pcap_next_ex(handle, &header, &packet);

        if (result == 1) {
            auto parsed = PacketParser::parse(packet, header->caplen);
            if (!parsed) {
                skipped++;
                continue;
            }

            captured++;

            CaptureItem item;
            item.key = FlowKey{
                parsed->src_ip_raw,
                parsed->dst_ip_raw,
                parsed->src_port,
                parsed->dst_port,
                parsed->protocol
            };
            item.pkt_info = PacketInfo{
                .payload_size   = parsed->payload_size,
                .tcp_flags      = parsed->tcp_flags,
                .tcp_window     = parsed->tcp_window_size,
                .tcp_header_len = parsed->tcp_header_len,
                .is_forward     = true  
            };

            if (!queue.push(item)) {
                break;
            }

        } else if (result == 0) {
            continue;  
        } else {
            std::fprintf(stderr, "[capture] pcap_next_ex error: %s\n",
                         pcap_geterr(handle));
            break;
        }
    }

    std::fprintf(stderr, "[capture] stopped: %llu captured, %llu skipped\n",
                 captured, skipped);
}

static void aggregation_thread(BoundedQueue<CaptureItem>& capture_queue,
                                BoundedQueue<ExpiredFlow>& inference_queue,
                                uint64_t flow_timeout_us,
                                std::atomic<std::size_t>& active_flows_out,
                                bool verbose) {

    FlowTable flow_table;

    constexpr auto REPORT_INTERVAL = std::chrono::seconds(5);
    const uint64_t FLOW_TIMEOUT_US = flow_timeout_us;

    auto last_report = SteadyClock::now();
    unsigned long long total_items = 0;
    unsigned long long expired_total = 0;

    CaptureItem item;

    while (capture_queue.pop(item)) {
        flow_table.update_bidir(item.key, item.pkt_info);
        total_items++;

        auto now = SteadyClock::now();
        if (now - last_report >= REPORT_INTERVAL) {
            auto expired = flow_table.get_expired(FLOW_TIMEOUT_US);
            expired_total += expired.size();

            for (auto& flow : expired) {
                if (!inference_queue.push(std::move(flow))) {
                    break;  
                }
            }

            active_flows_out.store(flow_table.size(),
                                   std::memory_order_relaxed);

            if (verbose) {
                std::printf("[aggregation] processed: %llu  |  active: %zu  |  "
                            "expired: %llu  |  q1: %zu  q2: %zu\n",
                            total_items, flow_table.size(),
                            expired_total,
                            capture_queue.size(),
                            inference_queue.size());
            }

            last_report = now;
        }
    }

    auto final_flows = flow_table.snapshot();
    for (auto& flow : final_flows) {
        inference_queue.push(std::move(flow));
    }

    std::fprintf(stderr, "[aggregation] stopped: %llu items, "
                         "%zu final flows sent to inference\n",
                 total_items, final_flows.size());
}

static void learn_thread(BoundedQueue<ExpiredFlow>& infer_queue,
                         const std::string& output_path,
                         int learn_seconds,
                         std::atomic<bool>& is_running) {
    BaselineBuilder builder;
    auto deadline = std::chrono::steady_clock::now()
                    + std::chrono::seconds(learn_seconds);

    std::fprintf(stderr, "[learn] learning normal traffic for %d seconds...\n",
                 learn_seconds);

    ExpiredFlow flow;
    while (infer_queue.pop(flow)) {
        auto& [key, stats] = flow;
        auto features = extract_features(key, stats);
        builder.add_sample(features);

        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            break;
        }
    }

    if (builder.sample_count() == 0) {
        std::fprintf(stderr, "[learn] no flows observed — baseline not saved\n");
        is_running.store(false);
        return;
    }

    auto baseline = builder.build();
    baseline.save(output_path);

    std::fprintf(stderr, "[learn] baseline saved: %llu samples, %zu features -> %s\n",
                 static_cast<unsigned long long>(builder.sample_count()),
                 baseline.feature_count(), output_path.c_str());
    is_running.store(false);
}

static void inference_thread(BoundedQueue<ExpiredFlow>& infer_queue,
                             BoundedQueue<ClassificationResult>& ui_queue,
                             const std::string& model_path,
                             const std::string& baseline_path,
                             float threshold) {

    std::optional<BaselineModel> baseline;
    if (!baseline_path.empty()) {
        baseline.emplace(BaselineModel::load(baseline_path));
        std::fprintf(stderr, "[inference] baseline loaded: %llu samples from %s\n",
                     static_cast<unsigned long long>(baseline->sample_count()),
                     baseline_path.c_str());
    }

    std::optional<RandomForest> forest;
    if (!model_path.empty()) {
        forest.emplace(load_model(model_path));
        std::fprintf(stderr, "[inference] forest loaded: %zu trees, %d features\n",
                     forest->tree_count(), FEATURE_COUNT);
    } else if (!baseline) {
        forest.emplace(build_toy_model());
        std::fprintf(stderr, "[inference] no baseline or model — using toy model\n");
    }

    unsigned long long classified = 0;
    unsigned long long anomalies  = 0;

    ExpiredFlow flow;

    while (infer_queue.pop(flow)) {
        auto& [key, stats] = flow;
        auto features = extract_features(key, stats);

        float anomaly_score = 0.0f;
        if (baseline) {
            anomaly_score = baseline->score(features);
        }

        std::string label;
        float confidence;

        if (baseline) {
            if (anomaly_score > threshold) {
                if (forest) {
                    auto pred = forest->predict(features);
                    if (pred.label != "normal") {
                        label      = pred.label;
                        confidence = pred.confidence;
                    } else {
                        label      = "anomaly";
                        confidence = std::min(
                            anomaly_score / (threshold * 2.0f), 1.0f);
                    }
                } else {
                    label      = "anomaly";
                    confidence = std::min(
                        anomaly_score / (threshold * 2.0f), 1.0f);
                }
            } else {
                label      = "normal";
                confidence = 1.0f - std::min(
                    anomaly_score / threshold, 1.0f);
            }
        } else {
            auto pred  = forest->predict(features);
            label      = pred.label;
            confidence = pred.confidence;
        }

        classified++;
        if (label != "normal") {
            anomalies++;
        }

        ClassificationResult result;
        result.key           = key;
        result.stats         = std::move(stats);
        result.label         = std::move(label);
        result.confidence    = confidence;
        result.anomaly_score = anomaly_score;
        result.classified_at = std::chrono::steady_clock::now();

        if (!ui_queue.push(std::move(result))) {
            break;
        }
    }

    std::fprintf(stderr, "[inference] stopped: %llu classified, %llu anomalies\n",
                 classified, anomalies);
}

static void debug_print_thread(BoundedQueue<ClassificationResult>& queue) {
    auto ip_str = [](uint32_t addr) -> std::string {
        const auto* b = reinterpret_cast<const uint8_t*>(&addr);
        char buf[22];
        std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
        return buf;
    };

    auto endpoint_str = [&ip_str](uint32_t ip, uint16_t port) -> std::string {
        auto s = ip_str(ip);
        if (port != 0) {
            s += ":" + std::to_string(port);
        }
        return s;
    };

    auto bytes_str = [](uint64_t bytes) -> std::string {
        char buf[32];
        if (bytes >= 1'048'576) {
            std::snprintf(buf, sizeof(buf), "%.1fMB",
                          static_cast<double>(bytes) / 1'048'576.0);
        } else if (bytes >= 1024) {
            std::snprintf(buf, sizeof(buf), "%.1fKB",
                          static_cast<double>(bytes) / 1024.0);
        } else {
            std::snprintf(buf, sizeof(buf), "%lluB",
                          static_cast<unsigned long long>(bytes));
        }
        return buf;
    };

    auto proto_name = [](uint8_t p) -> const char* {
        switch (p) {
            case PROTO_TCP:  return "TCP";
            case PROTO_UDP:  return "UDP";
            case PROTO_ICMP: return "ICMP";
            default:         return "OTHER";
        }
    };

    ClassificationResult r;

    while (queue.pop(r)) {
        bool is_anomaly = (r.label != "normal");
        const char* prefix = is_anomaly ? "[!]" : "[ ]";

        auto src = endpoint_str(r.key.src_ip, r.key.src_port);
        auto dst = endpoint_str(r.key.dst_ip, r.key.dst_port);
        auto bytes = bytes_str(r.stats.byte_count);

        auto duration_us = std::chrono::duration_cast<std::chrono::microseconds>(
            r.stats.last_seen - r.stats.first_seen).count();
        double duration_s = static_cast<double>(duration_us) / 1'000'000.0;

        std::printf("  %s [%-12s %3.0f%%]  %-21s -> %s\n"
                    "  %s   %s | %llu pkts | %s | %.1fs\n",
                    prefix,
                    r.label.c_str(),
                    static_cast<double>(r.confidence * 100.0f),
                    src.c_str(), dst.c_str(),
                    prefix,
                    proto_name(r.key.protocol),
                    static_cast<unsigned long long>(r.stats.packet_count),
                    bytes.c_str(), duration_s);
    }

    std::fprintf(stderr, "[debug_print] stopped\n");
}

static void ui_thread(BoundedQueue<ClassificationResult>& ui_queue,
                      BoundedQueue<CaptureItem>& capture_queue,
                      BoundedQueue<ExpiredFlow>& infer_queue,
                      const std::string& interface_name,
                      const std::atomic<bool>& is_running,
                      std::atomic<std::size_t>& active_flows_ref) {

    Dashboard dashboard(interface_name);

    while (is_running.load()) {

        std::vector<ClassificationResult> batch;
        std::size_t available = ui_queue.size();

        for (std::size_t i = 0; i < available; i++) {
            ClassificationResult r;
            if (!ui_queue.pop(r)) {
                break;
            }
            batch.push_back(std::move(r));
        }

        std::size_t active = active_flows_ref.load(
                                 std::memory_order_relaxed);
        std::size_t cap_q  = capture_queue.size();
        std::size_t inf_q  = infer_queue.size();

        dashboard.check_resize();
        dashboard.update(batch, active, cap_q, inf_q);

        int ch = getch();
        if (ch == 'q' || ch == 'Q') {
            break;
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}

int main(int argc, char* argv[]) {
    bool debug_mode = false;
    std::string model_path;
    std::string iface_request;
    std::string baseline_path;
    int  learn_seconds = 0;
    float threshold    = 3.0f;

    for (int i = 1; i < argc; i++) {
        if (std::strcmp(argv[i], "--debug") == 0) {
            debug_mode = true;
        } else if (std::strcmp(argv[i], "--model") == 0) {
            if (i + 1 < argc) {
                model_path = argv[++i];
            } else {
                std::fprintf(stderr, "--model requires a path argument\n");
                return EXIT_FAILURE;
            }
        } else if (std::strcmp(argv[i], "--interface") == 0) {
            if (i + 1 < argc) {
                iface_request = argv[++i];
            } else {
                std::fprintf(stderr, "--interface requires a name\n");
                return EXIT_FAILURE;
            }
        } else if (std::strcmp(argv[i], "--learn") == 0) {
            if (i + 1 < argc) {
                learn_seconds = std::atoi(argv[++i]);
                if (learn_seconds <= 0) {
                    std::fprintf(stderr,
                                 "--learn requires a positive number of seconds\n");
                    return EXIT_FAILURE;
                }
            } else {
                std::fprintf(stderr, "--learn requires a duration in seconds\n");
                return EXIT_FAILURE;
            }
        } else if (std::strcmp(argv[i], "--baseline") == 0) {
            if (i + 1 < argc) {
                baseline_path = argv[++i];
            } else {
                std::fprintf(stderr, "--baseline requires a path argument\n");
                return EXIT_FAILURE;
            }
        } else if (std::strcmp(argv[i], "--threshold") == 0) {
            if (i + 1 < argc) {
                threshold = static_cast<float>(std::atof(argv[++i]));
                if (threshold <= 0.0f) {
                    std::fprintf(stderr,
                                 "--threshold requires a positive number\n");
                    return EXIT_FAILURE;
                }
            } else {
                std::fprintf(stderr, "--threshold requires a value\n");
                return EXIT_FAILURE;
            }
        } else {
            std::fprintf(stderr, "Unknown flag: %s\n", argv[i]);
            std::fprintf(stderr,
                         "Usage: %s [--learn secs] [--baseline path] "
                         "[--model path] [--threshold float] "
                         "[--interface name] [--debug]\n", argv[0]);
            return EXIT_FAILURE;
        }
    }

    if (learn_seconds > 0 && baseline_path.empty()) {
        baseline_path = "baseline.json";
    }

    std::signal(SIGINT, signal_handler);

    char errbuf[PCAP_ERRBUF_SIZE];

    pcap_if_t* all_devs = nullptr;
    if (pcap_findalldevs(&all_devs, errbuf) == -1) {
        std::fprintf(stderr, "pcap_findalldevs failed: %s\n", errbuf);
        return EXIT_FAILURE;
    }

    if (all_devs == nullptr) {
        std::fprintf(stderr, "No interfaces found. Are you running with sudo?\n");
        return EXIT_FAILURE;
    }

    pcap_if_t* chosen = nullptr;

    if (!iface_request.empty()) {
        for (pcap_if_t* dev = all_devs; dev != nullptr; dev = dev->next) {
            if (iface_request == dev->name) {
                chosen = dev;
                break;
            }
        }
        if (chosen == nullptr) {
            std::fprintf(stderr, "Interface '%s' not found.\n",
                         iface_request.c_str());
            std::fprintf(stderr, "Available interfaces:\n");
            for (pcap_if_t* dev = all_devs; dev != nullptr; dev = dev->next) {
                std::fprintf(stderr, "  %s%s\n", dev->name,
                             (dev->flags & PCAP_IF_LOOPBACK) ? " (loopback)"
                                                             : "");
            }
            pcap_freealldevs(all_devs);
            return EXIT_FAILURE;
        }
    } else {
        for (pcap_if_t* dev = all_devs; dev != nullptr; dev = dev->next) {
            if ((dev->flags & PCAP_IF_LOOPBACK) != 0) continue;
            for (pcap_addr* addr = dev->addresses; addr != nullptr;
                 addr = addr->next) {
                if (addr->addr != nullptr &&
                    addr->addr->sa_family == AF_INET) {
                    chosen = dev;
                    break;
                }
            }
            if (chosen != nullptr) break;
        }

        if (chosen == nullptr) {
            std::fprintf(stderr, "No active non-loopback interface found.\n");
            pcap_freealldevs(all_devs);
            return EXIT_FAILURE;
        }
    }

    std::string interface_name = chosen->name;

    std::printf("Using interface: %s\n", interface_name.c_str());

    pcap_t* handle = pcap_open_live(interface_name.c_str(), 65535, 0, 100, errbuf);
    if (handle == nullptr) {
        std::fprintf(stderr, "pcap_open_live failed: %s\n", errbuf);
        pcap_freealldevs(all_devs);
        return EXIT_FAILURE;
    }
    pcap_freealldevs(all_devs);

    BoundedQueue<CaptureItem>            capture_queue(10'000);
    BoundedQueue<ExpiredFlow>            inference_queue(1'000);
    BoundedQueue<ClassificationResult>   ui_queue(1'000);

    std::atomic<std::size_t> active_flows{0};

    uint64_t flow_timeout_us = debug_mode ? 5'000'000 : 30'000'000;

    std::thread t_capture(capture_thread,
                          handle,
                          std::ref(capture_queue));

    std::thread t_aggregation(aggregation_thread,
                              std::ref(capture_queue),
                              std::ref(inference_queue),
                              flow_timeout_us,
                              std::ref(active_flows),
                              debug_mode);

    if (learn_seconds > 0) {
        std::printf("Learning mode: capturing normal traffic for %d seconds...\n",
                    learn_seconds);
        std::printf("Baseline will be saved to: %s\n\n", baseline_path.c_str());

        std::thread t_learn(learn_thread,
                            std::ref(inference_queue),
                            baseline_path,
                            learn_seconds,
                            std::ref(running));

        while (running.load()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
        }

        pcap_breakloop(handle);
        capture_queue.shutdown();
        t_capture.join();

        inference_queue.shutdown();
        t_aggregation.join();

        t_learn.join();

    } else {
        std::thread t_inference(inference_thread,
                                std::ref(inference_queue),
                                std::ref(ui_queue),
                                model_path,
                                baseline_path,
                                threshold);

        if (debug_mode) {
            std::printf("Pipeline started (4 threads, debug mode).  "
                        "Press Ctrl-C to stop.\n\n");

            std::thread t_debug(debug_print_thread, std::ref(ui_queue));

            while (running.load()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(200));
            }

            std::printf("\n\nShutting down...\n");

            pcap_breakloop(handle);
            capture_queue.shutdown();
            t_capture.join();

            inference_queue.shutdown();
            t_aggregation.join();

            ui_queue.shutdown();
            t_inference.join();
            t_debug.join();

        } else {
            std::thread t_ui(ui_thread,
                             std::ref(ui_queue),
                             std::ref(capture_queue),
                             std::ref(inference_queue),
                             interface_name,
                             std::cref(running),
                             std::ref(active_flows));

            t_ui.join();

            running.store(false);

            pcap_breakloop(handle);
            capture_queue.shutdown();
            t_capture.join();

            inference_queue.shutdown();
            t_aggregation.join();

            ui_queue.shutdown();
            t_inference.join();

            std::fprintf(stderr, "\nShutting down...\n");
        }
    }

    pcap_close(handle);

    std::fprintf(stderr, "Clean shutdown complete.\n");
    return 0;
}