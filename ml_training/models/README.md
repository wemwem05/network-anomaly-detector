# Model Weights

Place `model_weights.json` in this directory.

Download it from the [latest GitHub release](../../releases/latest), or train your own:

```bash
pip install scikit-learn pandas numpy
python3 ml_training/train_and_export.py
```

Training requires the [CIC-IDS-2017 dataset](https://www.unb.ca/cic/datasets/ids-2017.html) in `ml_training/datasets/CIC-IDS-2017/MachineLearningCVE/`.
