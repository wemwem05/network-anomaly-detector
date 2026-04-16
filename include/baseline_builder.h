/*
 * baseline_builder.h -- Online learning accumulator for baseline profiles.
 * Uses Welford's algorithm to compute per-feature mean and variance in a
 * single pass without storing all samples.
 */

#pragma once

#include <vector>
#include <cstdint>
#include <cmath>

#include "baseline_model.h"
#include "feature_extractor.h"

class BaselineBuilder {
public:
    explicit BaselineBuilder(int num_features = FEATURE_COUNT)
        : count_(0),
          means_(static_cast<std::size_t>(num_features), 0.0),
          m2s_(static_cast<std::size_t>(num_features), 0.0) {}

    void add_sample(const std::vector<float>& features) {
        count_++;
        double n = static_cast<double>(count_);

        for (std::size_t i = 0; i < features.size() && i < means_.size(); i++) {
            double val    = static_cast<double>(features[i]);
            double delta  = val - means_[i];
            means_[i]    += delta / n;
            double delta2 = val - means_[i];
            m2s_[i]      += delta * delta2;
        }
    }

    BaselineModel build() const {
        std::vector<FeatureProfile> profiles(means_.size());

        for (std::size_t i = 0; i < means_.size(); i++) {
            profiles[i].mean   = means_[i];
            profiles[i].stddev = (count_ > 1)
                ? std::sqrt(m2s_[i] / static_cast<double>(count_))
                : 0.0;
        }

        return BaselineModel(std::move(profiles), count_);
    }

    uint64_t sample_count() const { return count_; }

private:
    uint64_t            count_;
    std::vector<double> means_;
    std::vector<double> m2s_;
};
