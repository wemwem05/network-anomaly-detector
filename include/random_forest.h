/*
 * random_forest.h -- Hand-rolled RandomForest inference engine.
 * Trees are stored as flat arrays of TreeNodes for cache-friendly traversal.
 * The forest classifies by weighted majority vote across all trees.
 */

#pragma once

#include <cstdint>
#include <vector>
#include <string>
#include <unordered_map>
#include <cassert>

struct Prediction {
    std::string label;
    float       confidence;
};

struct TreeNode {
    int   feature_index;
    float threshold;
    int   left_child;
    int   right_child;
    std::string label;
    float       confidence;

    bool is_leaf() const { return left_child == -1; }
};

class DecisionTree {
public:
    explicit DecisionTree(std::vector<TreeNode> nodes,
                          std::string name = "tree")
        : nodes_(std::move(nodes)),
          name_(std::move(name)) {
        assert(!nodes_.empty() && "DecisionTree must have at least one node");
    }

    Prediction predict(const std::vector<float>& features) const {
        int node_idx = 0;

        while (!nodes_[node_idx].is_leaf()) {
            const auto& node = nodes_[node_idx];

            assert(node.feature_index >= 0 &&
                   static_cast<std::size_t>(node.feature_index) < features.size() &&
                   "feature_index out of bounds");

            if (features[node.feature_index] < node.threshold) {
                node_idx = node.left_child;
            } else {
                node_idx = node.right_child;
            }
        }

        const auto& leaf = nodes_[node_idx];
        return Prediction{leaf.label, leaf.confidence};
    }

    const std::string& name() const { return name_; }
    std::size_t node_count() const { return nodes_.size(); }

private:
    std::vector<TreeNode> nodes_;
    std::string name_;
};

class RandomForest {
public:
    explicit RandomForest(std::vector<DecisionTree> trees,
                          std::vector<std::string> class_names = {})
        : trees_(std::move(trees)),
          class_names_(std::move(class_names)) {
        assert(!trees_.empty() && "RandomForest must have at least one tree");
    }

    Prediction predict(const std::vector<float>& features) const {
        std::unordered_map<std::string, float> votes;
        float total_confidence = 0.0f;

        for (const auto& tree : trees_) {
            auto pred = tree.predict(features);
            votes[pred.label] += pred.confidence;
            total_confidence += pred.confidence;
        }

        std::string best_label;
        float best_score = -1.0f;

        for (const auto& [label, score] : votes) {
            if (score > best_score) {
                best_score = score;
                best_label = label;
            }
        }

        float normalized = (total_confidence > 0.0f)
                           ? best_score / total_confidence
                           : 0.0f;

        return Prediction{best_label, normalized};
    }

    std::size_t tree_count() const { return trees_.size(); }

    const std::vector<std::string>& class_names() const {
        return class_names_;
    }

private:
    std::vector<DecisionTree> trees_;
    std::vector<std::string> class_names_;
};
