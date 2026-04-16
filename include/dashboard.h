/*
 * dashboard.h — ncurses terminal dashboard for live traffic display.
 *
 * The Dashboard class owns the ncurses lifecycle: constructor calls
 * initscr() to take over the terminal, destructor calls endwin() to
 * restore it.  This is the RAII pattern — Resource Acquisition Is
 * Initialization — the same pattern we use for file handles and
 * mutexes.  It guarantees the terminal is restored even if an
 * exception is thrown.
 *
 * Layout:
 *   ┌─ header ───────────────────────────────────────────────┐
 *   │ stats bar: flows/sec, total, flagged                   │
 *   ├─ flow table ───────────────────────────────────────────┤
 *   │ scrolling list of classified flows                     │
 *   ├─ alert panel ──────────────────────────────────────────┤
 *   │ recent anomalies with timestamps                       │
 *   └───────────────────────────────────────────────────────-┘
 *
 * Thread safety: NOT thread-safe.  Designed to be called from a
 * single UI thread.  Other threads communicate via a BoundedQueue
 * of ClassificationResults.
 */

#pragma once

#include <ncurses.h>
#include <string>
#include <vector>
#include <deque>
#include <chrono>
#include <cstdint>

#include "flow.h"

namespace ui_fmt {

std::string format_endpoint(uint32_t ip, uint16_t port);

std::string format_bytes(uint64_t bytes);

attr_t label_attr(const std::string& label);

}  

enum ColorPair : int {
    PAIR_NORMAL    = 1,   
    PAIR_BOTNET    = 2,   
    PAIR_DDOS      = 3,   
    PAIR_SUSPICIOUS = 4,  
    PAIR_ALERT_BG  = 5,   
    PAIR_HEADER    = 6,   
    PAIR_BORDER    = 7,   
};

struct ClassificationResult {
    FlowKey     key;
    FlowStats   stats;
    std::string label;
    float       confidence;
    float       anomaly_score = 0.0f;
    std::chrono::steady_clock::time_point classified_at;
};

class Dashboard {
public:
    explicit Dashboard(const std::string& interface_name);

    ~Dashboard();

    Dashboard(const Dashboard&) = delete;
    Dashboard& operator=(const Dashboard&) = delete;
    Dashboard(Dashboard&&) = delete;
    Dashboard& operator=(Dashboard&&) = delete;

    void update(const std::vector<ClassificationResult>& results,
                std::size_t active_flows,
                std::size_t capture_qsize,
                std::size_t infer_qsize);

    bool check_resize();

private:
    WINDOW* header_win_  = nullptr;
    WINDOW* flow_win_    = nullptr;
    WINDOW* alert_win_   = nullptr;

    int screen_rows_ = 0;
    int screen_cols_ = 0;

    std::string interface_name_;
    std::deque<ClassificationResult> recent_flows_;
    std::deque<ClassificationResult> recent_alerts_;

    uint64_t total_classified_ = 0;
    uint64_t total_flagged_    = 0;
    uint64_t last_total_      = 0;
    std::chrono::steady_clock::time_point last_rate_time_;
    double flows_per_sec_     = 0.0;

    static constexpr std::size_t MAX_RECENT_FLOWS  = 500;
    static constexpr std::size_t MAX_RECENT_ALERTS = 100;

    void create_windows();
    void destroy_windows();
    void draw_header(std::size_t active_flows,
                     std::size_t capture_qsize,
                     std::size_t infer_qsize);
    void draw_flow_table();
    void draw_alerts();

};
