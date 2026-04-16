/*
 * toy_model.h -- Hardcoded 3-tree RandomForest for development and testing.
 * Uses hand-picked thresholds (not trained on real data). Replaced by
 * model_loader.h for production use with --model flag.
 */

#pragma once

#include "random_forest.h"
#include "feature_extractor.h"

inline RandomForest build_toy_model() {

    std::vector<TreeNode> tree1_nodes = {
        /* 0 */ {FEAT_SPKTS,          10.0f,       1,   2,   "",             0.0f},
        /* 1 */ {FEAT_FLOW_IAT_MEAN,  500.0f,      3,   4,   "",             0.0f},
        /* 2 */ {FEAT_SPKTS,          10000.0f,     5,   6,   "",             0.0f},
        /* 3 */ {-1,                  0.0f,        -1,  -1,   "port_scan",    0.75f},
        /* 4 */ {-1,                  0.0f,        -1,  -1,   "normal",       0.70f},
        /* 5 */ {FEAT_SBYTES,         500000.0f,    7,   8,   "",             0.0f},
        /* 6 */ {FEAT_SMEAN,          100.0f,       9,  10,   "",             0.0f},
        /* 7 */ {-1,                  0.0f,        -1,  -1,   "normal",       0.80f},
        /* 8 */ {-1,                  0.0f,        -1,  -1,   "exfiltration", 0.65f},
        /* 9 */ {-1,                  0.0f,        -1,  -1,   "ddos",         0.90f},
        /*10 */ {-1,                  0.0f,        -1,  -1,   "normal",       0.75f},
    };

    std::vector<TreeNode> tree2_nodes = {
        /* 0 */ {FEAT_SPKTS,          5.0f,        1,  4,   "",           0.0f},
        /* 1 */ {FEAT_FLOW_IAT_MEAN,  500.0f,      2,  3,   "",           0.0f},
        /* 2 */ {-1,                  0.0f,        -1, -1,   "port_scan",  0.80f},
        /* 3 */ {-1,                  0.0f,        -1, -1,   "normal",     0.65f},
        /* 4 */ {FEAT_SYN_FLAG_COUNT, 1000.0f,      5,  6,   "",           0.0f},
        /* 5 */ {-1,                  0.0f,        -1, -1,   "normal",     0.75f},
        /* 6 */ {-1,                  0.0f,        -1, -1,   "ddos",       0.80f},
    };

    std::vector<TreeNode> tree3_nodes = {
        /* 0 */ {FEAT_SBYTES,        1000000.0f,  1,  2,   "",             0.0f},
        /* 1 */ {-1,                 0.0f,       -1, -1,   "normal",       0.80f},
        /* 2 */ {FEAT_DOWN_UP_RATIO, 0.1f,        3,  4,   "",             0.0f},
        /* 3 */ {-1,                 0.0f,       -1, -1,   "exfiltration", 0.75f},
        /* 4 */ {FEAT_DURATION,      5000000.0f,  5,  6,   "",             0.0f},
        /* 5 */ {-1,                 0.0f,       -1, -1,   "normal",       0.70f},
        /* 6 */ {-1,                 0.0f,       -1, -1,   "exfiltration", 0.65f},
    };

    std::vector<DecisionTree> trees;
    trees.emplace_back(std::move(tree1_nodes), "volume_detector");
    trees.emplace_back(std::move(tree2_nodes), "scan_detector");
    trees.emplace_back(std::move(tree3_nodes), "exfil_detector");

    return RandomForest(
        std::move(trees),
        {"normal", "ddos", "port_scan", "exfiltration"}
    );
}
