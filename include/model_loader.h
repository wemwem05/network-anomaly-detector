#pragma once

#include <string>
#include <vector>
#include <fstream>
#include <stdexcept>

#include "random_forest.h"
#include "nlohmann_json.hpp"

using json = nlohmann::json;

inline RandomForest load_model(const std::string& path) {
    std::ifstream file(path);
    if (!file.is_open()) {
        throw std::runtime_error("Cannot open model file: " + path);
    }

    json data;
    try {
        data = json::parse(file);
    } catch (const json::parse_error& e) {
        throw std::runtime_error(
            "JSON parse error in " + path + ": " + e.what());
    }

    int n_features = data.at("n_features").get<int>();

    auto class_names_json = data.at("class_names");
    std::vector<std::string> class_names;
    for (const auto& name : class_names_json) {
        class_names.push_back(name.get<std::string>());
    }

    auto trees_json = data.at("trees");
    std::vector<DecisionTree> trees;
    trees.reserve(trees_json.size());

    for (const auto& tree_json : trees_json) {
        std::string tree_name = tree_json.at("name").get<std::string>();
        auto nodes_json = tree_json.at("nodes");

        if (nodes_json.empty()) {
            throw std::runtime_error(
                "Tree '" + tree_name + "' has zero nodes");
        }

        std::vector<TreeNode> nodes;
        nodes.reserve(nodes_json.size());

        for (const auto& n : nodes_json) {
            TreeNode node;
            node.feature_index = n.at("f").get<int>();
            node.threshold     = n.at("t").get<float>();
            node.left_child    = n.at("l").get<int>();
            node.right_child   = n.at("r").get<int>();
            node.label         = n.at("label").get<std::string>();
            node.confidence    = n.at("c").get<float>();

            if (!node.is_leaf()) {
                if (node.feature_index < 0 ||
                    node.feature_index >= n_features) {
                    throw std::runtime_error(
                        "Tree '" + tree_name + "' node references "
                        "feature index " +
                        std::to_string(node.feature_index) +
                        " but model has " +
                        std::to_string(n_features) + " features");
                }
            }

            nodes.push_back(std::move(node));
        }

        trees.emplace_back(std::move(nodes), tree_name);
    }

    std::fprintf(stderr, "[model] loaded %zu trees, %d features, "
                         "%zu classes from %s\n",
                 trees.size(), n_features,
                 class_names.size(), path.c_str());

    return RandomForest(std::move(trees), std::move(class_names));
}
