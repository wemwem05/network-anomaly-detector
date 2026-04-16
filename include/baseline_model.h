/*
 * baseline_model.h -- Unsupervised anomaly scorer using per-feature z-scores.
 * Stores mean/stddev for each of the 83 features learned from normal traffic.
 * Scores a flow by computing z-scores and averaging the top-K most deviant.
 */

#pragma once

#include <vector>
#include <string>
#include <cmath>
#include <algorithm>
#include <functional>
#include <fstream>
#include <stdexcept>

#include "feature_extractor.h"
#include "nlohmann_json.hpp"

struct FeatureProfile {
    double mean   = 0.0;
    double stddev = 0.0;
};

class BaselineModel {
public:
    BaselineModel() = default;

    BaselineModel(std::vector<FeatureProfile> profiles, uint64_t sample_count)
        : profiles_(std::move(profiles)), sample_count_(sample_count) {}

    float score(const std::vector<float>& features) const {
        if (profiles_.empty()) return 0.0f;

        std::vector<float> z_scores;
        z_scores.reserve(features.size());

        for (std::size_t i = 0; i < features.size() && i < profiles_.size(); i++) {
            if (profiles_[i].stddev < 1e-9) continue;
            double z = std::abs(static_cast<double>(features[i]) - profiles_[i].mean)
                       / profiles_[i].stddev;
            z_scores.push_back(static_cast<float>(z));
        }

        if (z_scores.empty()) return 0.0f;

        std::sort(z_scores.begin(), z_scores.end(), std::greater<float>());
        constexpr std::size_t TOP_K = 10;
        std::size_t k = std::min(TOP_K, z_scores.size());
        float sum = 0.0f;
        for (std::size_t i = 0; i < k; i++) {
            sum += z_scores[i];
        }
        return sum / static_cast<float>(k);
    }

    uint64_t    sample_count()  const { return sample_count_; }
    std::size_t feature_count() const { return profiles_.size(); }
    bool        empty()         const { return profiles_.empty(); }

    void save(const std::string& path) const {
        using json = nlohmann::json;

        json j;
        j["sample_count"]  = sample_count_;
        j["feature_count"] = static_cast<int>(profiles_.size());

        json feat_arr = json::array();
        for (std::size_t i = 0; i < profiles_.size(); i++) {
            feat_arr.push_back({
                {"name",   i < FEATURE_NAMES.size() ? FEATURE_NAMES[i] : "unknown"},
                {"mean",   profiles_[i].mean},
                {"stddev", profiles_[i].stddev}
            });
        }
        j["features"] = feat_arr;

        std::ofstream file(path);
        if (!file.is_open()) {
            throw std::runtime_error("Cannot write baseline to: " + path);
        }
        file << j.dump(2);
    }

    static BaselineModel load(const std::string& path) {
        using json = nlohmann::json;

        std::ifstream file(path);
        if (!file.is_open()) {
            throw std::runtime_error("Cannot open baseline file: " + path);
        }

        json j = json::parse(file);
        uint64_t samples = j.at("sample_count").get<uint64_t>();

        std::vector<FeatureProfile> profiles;
        for (const auto& f : j.at("features")) {
            profiles.push_back({
                f.at("mean").get<double>(),
                f.at("stddev").get<double>()
            });
        }

        return BaselineModel(std::move(profiles), samples);
    }

private:
    std::vector<FeatureProfile> profiles_;
    uint64_t sample_count_ = 0;
};
