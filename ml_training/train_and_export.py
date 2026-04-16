"""
train_and_export.py -- Train a RandomForest on CIC-IDS-2017 and export
                       tree weights as JSON for our C++ inference engine.

Usage:
    python3 ml_training/train_and_export.py

Output:
    ml_training/models/model_weights.json

The critical contract between this script and the C++ side:
    Feature index N in this script MUST correspond to FEAT_* index N
    in include/feature_extractor.h.  If they drift apart, the model
    will silently produce garbage -- no error, just wrong predictions.
    The FEATURE_MAP below is the single source of truth for this mapping.
"""

import json
import os
import glob
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DATASET_DIR = os.path.join(SCRIPT_DIR, "datasets", "CIC-IDS-2017", "MachineLearningCVE")
OUTPUT_PATH = os.path.join(SCRIPT_DIR, "models", "model_weights.json")


# ── Label mapping ──────────────────────────────────────────────────
# CIC-IDS-2017 has 14 attack types + BENIGN.  We group them into
# broader categories that match what our dashboard displays.

LABEL_MAP = {
    "BENIGN":                       "normal",
    "DDoS":                         "ddos",
    "DoS Hulk":                     "ddos",
    "DoS GoldenEye":                "ddos",
    "DoS slowloris":                "ddos",
    "DoS Slowhttptest":             "ddos",
    "PortScan":                     "port_scan",
    "FTP-Patator":                  "brute_force",
    "SSH-Patator":                  "brute_force",
    "Web Attack \x96 Brute Force":   "web_attack",
    "Web Attack \x96 XSS":          "web_attack",
    "Web Attack \x96 Sql Injection": "web_attack",
    "Web Attack \ufffd Brute Force": "web_attack",
    "Web Attack \ufffd XSS":        "web_attack",
    "Web Attack \ufffd Sql Injection":"web_attack",
    "Web Attack \u2013 Brute Force": "web_attack",
    "Web Attack \u2013 XSS":        "web_attack",
    "Web Attack \u2013 Sql Injection":"web_attack",
    "Bot":                          "bot",
    "Infiltration":                 "infiltration",
    "Heartbleed":                   "infiltration",
}

CLASS_NAMES = ["normal", "ddos", "port_scan", "brute_force",
               "web_attack", "bot", "infiltration"]


FEATURE_MAP = [
    "Flow Duration",                 
    "Total Fwd Packets",             
    "Total Backward Packets",         
    "Total Length of Fwd Packets",    
    "Total Length of Bwd Packets",    
    None,                             
    "Fwd Packet Length Mean",         
    "Bwd Packet Length Mean",         
    "Flow IAT Mean",                  
    "Flow IAT Std",                   
    "Fwd PSH Flags",                  
    "Bwd PSH Flags",                  
    "Fwd URG Flags",                  
    "Bwd URG Flags",                  
    "Packet Length Mean",             
    "Packet Length Std",              
    "Packet Length Variance",         
    "FIN Flag Count",                 
    "SYN Flag Count",                 
    "RST Flag Count",                 
    "PSH Flag Count",                 
    "ACK Flag Count",                 
    "URG Flag Count",                 
    None,                             
    None,                             
    None,                             
    None,                             
    None,                             
    None,                             
    "Flow IAT Max",                 
    "Flow IAT Min",               
    "Max Packet Length",           
    "Min Packet Length",            
    "Fwd Packet Length Max",        
    "Fwd Packet Length Min",         
    "Total Length of Fwd Packets",    
    "Bwd Packet Length Max",         
    "Bwd Packet Length Min",         
    "Total Length of Bwd Packets",   
    "ECE Flag Count",                 
    "CWE Flag Count",                 
    "Fwd Header Length",             
    "Bwd Header Length",              
    "Fwd IAT Mean",                   
    "Fwd IAT Std",                    
    "Fwd IAT Max",                    
    "Fwd IAT Min",                    
    "Fwd IAT Total",                  
    "Bwd IAT Mean",                   
    "Bwd IAT Std",                    
    "Bwd IAT Max",                    
    "Bwd IAT Min",                    
    "Bwd IAT Total",                  
    "Active Mean",                    
    "Active Max",                     
    "Idle Mean",                      
    "Idle Max",                       
    "Fwd Packet Length Std",          
    "Subflow Fwd Packets",            
    "Subflow Fwd Bytes",              
    "Subflow Bwd Packets",           
    "Subflow Bwd Bytes",              
    "Fwd Avg Bulk Rate",              
    "Fwd Avg Bytes/Bulk",             
    None,                            
    "Bwd Avg Bulk Rate",             
    "Bwd Avg Bytes/Bulk",             
    None,                             
    "Init_Win_bytes_forward",         
    "Init_Win_bytes_backward",        
    "Bwd Packet Length Std",          
    None,                             
    None,                             
    None,                             
    None,                             
    "Flow Packets/s",                 
    "Flow Bytes/s",                   
    "Down/Up Ratio",                  
    "Average Packet Size",            
    "Avg Fwd Segment Size",           
    "Avg Bwd Segment Size",           
    "Fwd Avg Packets/Bulk",           
    "Bwd Avg Packets/Bulk",           
]

assert len(FEATURE_MAP) == 83, f"Expected 83 features, got {len(FEATURE_MAP)}"


def load_dataset():
    csv_files = sorted(glob.glob(os.path.join(DATASET_DIR, "*.csv")))
    if not csv_files:
        raise FileNotFoundError(f"No CSV files found in {DATASET_DIR}")

    print(f"Loading {len(csv_files)} CSV files...")
    frames = []
    for path in csv_files:
        df = pd.read_csv(path, low_memory=False)
        df.columns = df.columns.str.strip()
        print(f"  {os.path.basename(path)}: {len(df)} rows")
        frames.append(df)

    df = pd.concat(frames, ignore_index=True)
    print(f"Total: {len(df)} rows")
    return df



def build_feature_matrix(df):
    """
    Construct an (N, 83) numpy array where column i matches FEAT_* index i
    in our C++ feature_extractor.h.

    Some features come directly from CSV columns.  Others are computed
    from existing columns (rates, ratios).  A few have no CSV equivalent
    and are set to 0 (bulk duration metrics, header length min/max).
    """
    n = len(df)
    X = np.zeros((n, 83), dtype=np.float64)

    def col(name):
        if name in df.columns:
            return pd.to_numeric(df[name], errors="coerce").fillna(0).values
        print(f"  WARNING: column '{name}' not found, using zeros")
        return np.zeros(n)

    for i, csv_col in enumerate(FEATURE_MAP):
        if csv_col is not None:
            X[:, i] = col(csv_col)

    duration_us = X[:, 0]  
    duration_s = duration_us / 1_000_000.0
    safe_dur = np.where(duration_s > 0, duration_s, 1.0)

    fwd_bytes = X[:, 3]    
    bwd_bytes = X[:, 4]    
    fwd_pkts  = X[:, 1]    
    bwd_pkts  = X[:, 2]    
    total_pkts = fwd_pkts + bwd_pkts
    total_bytes = fwd_bytes + bwd_bytes

    X[:, 5] = fwd_bytes * 8.0 / safe_dur
    X[:, 23] = bwd_bytes * 8.0 / safe_dur
    X[:, 24] = total_pkts / safe_dur
    X[:, 25] = fwd_pkts / safe_dur
    X[:, 26] = bwd_pkts / safe_dur
    X[:, 27] = np.where(total_pkts > 0, fwd_pkts / total_pkts, 0)
    X[:, 28] = np.where(total_bytes > 0, fwd_bytes / total_bytes, 0)
    X[:, 71] = col("Fwd Header Length")   
    X[:, 72] = 0                           
    X[:, 73] = col("Bwd Header Length")   
    X[:, 74] = 0                           

    X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)

    return X


def map_labels(df):
    """Map raw CIC-IDS-2017 labels to our broad categories."""
    raw_labels = df["Label"].str.strip().values
    mapped = []
    unmapped_counts = {}

    for lbl in raw_labels:
        if lbl in LABEL_MAP:
            mapped.append(LABEL_MAP[lbl])
        else:
            found = False
            for key, val in LABEL_MAP.items():
                if key.lower().replace(" ", "") == lbl.lower().replace(" ", ""):
                    mapped.append(val)
                    found = True
                    break
            if not found:
                unmapped_counts[lbl] = unmapped_counts.get(lbl, 0) + 1
                mapped.append("normal")  

    if unmapped_counts:
        print(f"  WARNING: unmapped labels (defaulted to 'normal'):")
        for lbl, count in unmapped_counts.items():
            print(f"    '{lbl}': {count}")

    return np.array(mapped)


def export_forest(model, class_names):
    """
    Convert scikit-learn's internal tree representation into our
    C++ TreeNode flat array format.

    scikit-learn stores each tree as parallel arrays:
      tree.feature        -- feature index per node (-2 for leaves)
      tree.threshold      -- split value per node
      tree.children_left  -- left child index (-1 for leaves)
      tree.children_right -- right child index (-1 for leaves)
      tree.value          -- shape (n_nodes, 1, n_classes), vote counts

    Our C++ TreeNode has:
      feature_index, threshold, left_child, right_child, label, confidence
    """
    forest_data = {
        "n_features": int(model.n_features_in_),
        "n_trees": len(model.estimators_),
        "class_names": class_names,
        "trees": []
    }

    for i, estimator in enumerate(model.estimators_):
        tree = estimator.tree_
        nodes = []

        for node_id in range(tree.node_count):
            left = int(tree.children_left[node_id])
            right = int(tree.children_right[node_id])
            is_leaf = (left == -1)

            if is_leaf:
                counts = tree.value[node_id][0]
                total = counts.sum()
                best_idx = int(counts.argmax())
                confidence = float(counts[best_idx] / total) if total > 0 else 0.0

                nodes.append({
                    "f": -1,
                    "t": 0.0,
                    "l": -1,
                    "r": -1,
                    "label": class_names[best_idx],
                    "c": round(confidence, 4)
                })
            else:
                nodes.append({
                    "f": int(tree.feature[node_id]),
                    "t": round(float(tree.threshold[node_id]), 6),
                    "l": left,
                    "r": right,
                    "label": "",
                    "c": 0.0
                })

        forest_data["trees"].append({
            "name": f"tree_{i}",
            "nodes": nodes
        })

    return forest_data



def main():
    df = load_dataset()
    print("\nBuilding 83-feature matrix...")
    X = build_feature_matrix(df)
    print(f"  Shape: {X.shape}")

    print("\nMapping labels...")
    y = map_labels(df)
    unique, counts = np.unique(y, return_counts=True)
    print("  Class distribution:")
    for cls, cnt in sorted(zip(unique, counts), key=lambda x: -x[1]):
        print(f"    {cls:15s}: {cnt:>8,} ({100*cnt/len(y):.1f}%)")

    print("\nSplitting 80/20...")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    print(f"  Train: {len(X_train):,}  Test: {len(X_test):,}")

    print("\nTraining RandomForest (100 trees, max_depth=20)...")
    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        random_state=42,
        n_jobs=-1,       
    )
    model.fit(X_train, y_train)
    print("\n── Test set evaluation ──")
    y_pred = model.predict(X_test)
    print(classification_report(y_pred=y_pred, y_true=y_test, digits=4))

    accuracy = model.score(X_test, y_test)
    print(f"Overall accuracy: {accuracy:.4f}")
    print("\n── Top 15 features by importance ──")
    from feature_extractor_names import FEATURE_NAMES  
    importances = model.feature_importances_
    top_idx = np.argsort(importances)[::-1][:15]
    for rank, idx in enumerate(top_idx, 1):
        name = FEATURE_NAMES[idx] if idx < len(FEATURE_NAMES) else f"feat_{idx}"
        print(f"  {rank:2d}. [{idx:2d}] {name:30s} {importances[idx]:.4f}")

    print(f"\nExporting to {OUTPUT_PATH}...")
    class_names = list(model.classes_)
    forest_data = export_forest(model, class_names)

    with open(OUTPUT_PATH, "w") as f:
        json.dump(forest_data, f)

    file_size_mb = os.path.getsize(OUTPUT_PATH) / 1_048_576
    total_nodes = sum(len(t["nodes"]) for t in forest_data["trees"])
    print(f"  {len(forest_data['trees'])} trees, {total_nodes:,} total nodes")
    print(f"  File size: {file_size_mb:.1f} MB")
    print("\nDone.")


if __name__ == "__main__":
    main()