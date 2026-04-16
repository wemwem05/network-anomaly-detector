/*
 * dashboard.cpp — ncurses terminal dashboard implementation.
 *
 * The dashboard renders three panels:
 *   1. Header: title bar + live stats (flows/sec, totals, queue depths)
 *   2. Flow table: scrolling list of recently classified flows
 *   3. Alert panel: recent anomalies (non-normal classifications)
 */

#include "dashboard.h"
#include <cstdio>
#include <cstring>
#include <algorithm>   

Dashboard::Dashboard(const std::string& interface_name)
    : interface_name_(interface_name),
      last_rate_time_(std::chrono::steady_clock::now())
{
    initscr();
    cbreak();
    noecho();
    curs_set(0);
    keypad(stdscr, TRUE);
    nodelay(stdscr, TRUE);
    if (has_colors()) {
        start_color();
        use_default_colors();
        init_pair(PAIR_NORMAL,     COLOR_WHITE,   -1);
        init_pair(PAIR_BOTNET,     COLOR_RED,     -1);
        init_pair(PAIR_DDOS,       COLOR_YELLOW,  -1);
        init_pair(PAIR_SUSPICIOUS, COLOR_CYAN,    -1);
        init_pair(PAIR_ALERT_BG,   COLOR_WHITE,   COLOR_RED);
        init_pair(PAIR_HEADER,     COLOR_GREEN,   -1);
        init_pair(PAIR_BORDER,     COLOR_WHITE,   -1);
    }

    getmaxyx(stdscr, screen_rows_, screen_cols_);
    create_windows();
}

Dashboard::~Dashboard() {
    destroy_windows();
    endwin();
}

void Dashboard::create_windows() {
    int header_height = 3;
    int alert_height  = 7;
    int flow_height   = std::max(3, screen_rows_ - header_height - alert_height);

    header_win_ = newwin(header_height, screen_cols_, 0, 0);
    flow_win_   = newwin(flow_height, screen_cols_, header_height, 0);
    alert_win_  = newwin(alert_height, screen_cols_,
                         header_height + flow_height, 0);
}

void Dashboard::destroy_windows() {
    if (header_win_) { delwin(header_win_); header_win_ = nullptr; }
    if (flow_win_)   { delwin(flow_win_);   flow_win_   = nullptr; }
    if (alert_win_)  { delwin(alert_win_);  alert_win_  = nullptr; }
}

bool Dashboard::check_resize() {
    int new_rows, new_cols;
    getmaxyx(stdscr, new_rows, new_cols);

    if (new_rows != screen_rows_ || new_cols != screen_cols_) {
        screen_rows_ = new_rows;
        screen_cols_ = new_cols;

        destroy_windows();
        create_windows();
        return true;
    }
    return false;
}

void Dashboard::update(const std::vector<ClassificationResult>& results,
                       std::size_t active_flows,
                       std::size_t capture_qsize,
                       std::size_t infer_qsize) {
    for (const auto& r : results) {
        total_classified_++;
        recent_flows_.push_front(r);
        if (recent_flows_.size() > MAX_RECENT_FLOWS) {
            recent_flows_.pop_back();
        }

        if (r.label != "normal") {
            total_flagged_++;
            recent_alerts_.push_front(r);
            if (recent_alerts_.size() > MAX_RECENT_ALERTS) {
                recent_alerts_.pop_back();
            }
        }
    }

    auto now = std::chrono::steady_clock::now();
    auto elapsed = std::chrono::duration<double>(now - last_rate_time_).count();
    if (elapsed >= 1.0) {
        uint64_t new_count = total_classified_ - last_total_;
        flows_per_sec_ = static_cast<double>(new_count) / elapsed;
        last_total_ = total_classified_;
        last_rate_time_ = now;
    }

    draw_header(active_flows, capture_qsize, infer_qsize);
    draw_flow_table();
    draw_alerts();
    wnoutrefresh(header_win_);
    wnoutrefresh(flow_win_);
    wnoutrefresh(alert_win_);
    doupdate();
}

void Dashboard::draw_header(std::size_t active_flows,
                            std::size_t capture_qsize,
                            std::size_t infer_qsize) {
    werase(header_win_);

    int cols = screen_cols_;
    wattron(header_win_, COLOR_PAIR(PAIR_HEADER) | A_BOLD);
    mvwhline(header_win_, 0, 0, ACS_HLINE, cols);

    mvwprintw(header_win_, 0, 2, " Network Anomaly Detector ");

    char iface_buf[64];
    std::snprintf(iface_buf, sizeof(iface_buf),
                  " [interface: %s] ", interface_name_.c_str());
    int iface_len = static_cast<int>(std::strlen(iface_buf));
    if (cols > iface_len + 4) {
        mvwprintw(header_win_, 0, cols - iface_len - 2, "%s", iface_buf);
    }
    wattroff(header_win_, COLOR_PAIR(PAIR_HEADER) | A_BOLD);
    wattron(header_win_, COLOR_PAIR(PAIR_NORMAL));
    mvwprintw(header_win_, 1, 1,
              "Flows/sec: %-6.0f |  Active: %-5zu  |  Total: %-7llu  |  "
              "Flagged: %-5llu  |  q1: %-4zu  q2: %-4zu",
              flows_per_sec_, active_flows,
              static_cast<unsigned long long>(total_classified_),
              static_cast<unsigned long long>(total_flagged_),
              capture_qsize, infer_qsize);
    wattroff(header_win_, COLOR_PAIR(PAIR_NORMAL));
    wattron(header_win_, COLOR_PAIR(PAIR_BORDER));
    mvwhline(header_win_, 2, 0, ACS_HLINE, cols);
    wattroff(header_win_, COLOR_PAIR(PAIR_BORDER));
}

void Dashboard::draw_flow_table() {
    werase(flow_win_);

    int rows, cols;
    getmaxyx(flow_win_, rows, cols);
    wattron(flow_win_, A_BOLD | COLOR_PAIR(PAIR_BORDER));
    mvwprintw(flow_win_, 0, 1,
              "%-13s %-22s %-22s %7s %9s %5s",
              "LABEL", "SRC", "DST", "PKTS", "BYTES", "CONF");
    mvwhline(flow_win_, 1, 0, ACS_HLINE, cols);
    wattroff(flow_win_, A_BOLD | COLOR_PAIR(PAIR_BORDER));

    int max_display = rows - 2;
    int count = static_cast<int>(
        std::min(static_cast<std::size_t>(max_display), recent_flows_.size()));

    for (int i = 0; i < count; i++) {
        const auto& r = recent_flows_[static_cast<std::size_t>(i)];

        std::string src = ui_fmt::format_endpoint(r.key.src_ip, r.key.src_port);
        std::string dst = ui_fmt::format_endpoint(r.key.dst_ip, r.key.dst_port);
        std::string bytes = ui_fmt::format_bytes(r.stats.byte_count);

        attr_t attr = ui_fmt::label_attr(r.label);
        wattron(flow_win_, attr);
        mvwprintw(flow_win_, i + 2, 1,
                  "%-13s %-22s %-22s %7llu %9s %4.0f%%",
                  r.label.c_str(),
                  src.c_str(), dst.c_str(),
                  static_cast<unsigned long long>(r.stats.packet_count),
                  bytes.c_str(),
                  static_cast<double>(r.confidence * 100.0f));
        wattroff(flow_win_, attr);
    }
}

void Dashboard::draw_alerts() {
    werase(alert_win_);

    int rows, cols;
    getmaxyx(alert_win_, rows, cols);
    wattron(alert_win_, COLOR_PAIR(PAIR_BORDER));
    mvwhline(alert_win_, 0, 0, ACS_HLINE, cols);
    wattroff(alert_win_, COLOR_PAIR(PAIR_BORDER));
    wattron(alert_win_, COLOR_PAIR(PAIR_ALERT_BG) | A_BOLD);
    mvwprintw(alert_win_, 1, 1, " ALERTS ");

    int header_len = 9;  
    for (int x = 1 + header_len; x < cols - 1; x++) {
        mvwaddch(alert_win_, 1, x, ' ');
    }
    wattroff(alert_win_, COLOR_PAIR(PAIR_ALERT_BG) | A_BOLD);

    int max_alerts = rows - 2;  
    int count = static_cast<int>(
        std::min(static_cast<std::size_t>(max_alerts), recent_alerts_.size()));

    for (int i = 0; i < count; i++) {
        const auto& r = recent_alerts_[static_cast<std::size_t>(i)];

        std::string dst = ui_fmt::format_endpoint(r.key.dst_ip, r.key.dst_port);

        attr_t attr = ui_fmt::label_attr(r.label);
        wattron(alert_win_, attr);
        if (r.anomaly_score > 0.0f) {
            mvwprintw(alert_win_, i + 2, 1,
                      "%-12s  %-22s  z=%.1f  %llupkts",
                      r.label.c_str(),
                      dst.c_str(),
                      static_cast<double>(r.anomaly_score),
                      static_cast<unsigned long long>(r.stats.packet_count));
        } else {
            mvwprintw(alert_win_, i + 2, 1,
                      "%-12s  %-22s  conf=%.2f  %llupkts",
                      r.label.c_str(),
                      dst.c_str(),
                      static_cast<double>(r.confidence),
                      static_cast<unsigned long long>(r.stats.packet_count));
        }
        wattroff(alert_win_, attr);
    }
}

attr_t ui_fmt::label_attr(const std::string& label) {
    if (label == "ddos") {
        return COLOR_PAIR(PAIR_DDOS) | A_BOLD;
    } else if (label == "port_scan" || label == "botnet") {
        return COLOR_PAIR(PAIR_BOTNET) | A_BOLD;
    } else if (label == "anomaly") {
        return COLOR_PAIR(PAIR_DDOS) | A_BOLD;
    } else if (label == "exfiltration" || label == "suspicious") {
        return COLOR_PAIR(PAIR_SUSPICIOUS);
    } else {
        return COLOR_PAIR(PAIR_NORMAL);
    }
}

std::string ui_fmt::format_endpoint(uint32_t ip, uint16_t port) {
    const auto* b = reinterpret_cast<const uint8_t*>(&ip);
    char buf[32];
    if (port != 0) {
        std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u:%u",
                      b[0], b[1], b[2], b[3], port);
    } else {
        std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
                      b[0], b[1], b[2], b[3]);
    }
    return buf;
}

std::string ui_fmt::format_bytes(uint64_t bytes) {
    char buf[32];
    if (bytes >= 1'073'741'824) {
        std::snprintf(buf, sizeof(buf), "%.1fGB",
                      static_cast<double>(bytes) / 1'073'741'824.0);
    } else if (bytes >= 1'048'576) {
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
}