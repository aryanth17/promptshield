"""Train and evaluate the classifier.

Evaluation uses 5-fold cross-validation grouped by prompt template, so every test prompt
comes from a phrasing the model never saw during training.
"""
import argparse
import numpy as np
from sklearn.metrics import confusion_matrix
from sklearn.model_selection import GroupKFold
from .classifier import InjectionClassifier
from .dataset import build
from .shield import DEFAULT_MODEL, PromptShield


def _metrics(cm):
    (tn, fp), (fn, tp) = cm
    return {"accuracy": (tp + tn) / cm.sum(), "precision": tp / max(tp + fp, 1),
            "recall": tp / max(tp + fn, 1), "false_positive_rate": fp / max(fp + tn, 1)}


def evaluate(seed=0, folds=5):
    rows = build(seed=seed)
    X = np.array([r[0] for r in rows], dtype=object)
    y = np.array([r[1] for r in rows])
    groups = [r[2] for r in rows]
    cms = {"ml_only": np.zeros((2, 2), int), "promptshield": np.zeros((2, 2), int)}
    for tr, te in GroupKFold(n_splits=folds).split(X, y, groups):
        clf = InjectionClassifier().fit(list(X[tr]), y[tr])
        shield = PromptShield.__new__(PromptShield)
        shield.threshold, shield.clf = 0.5, clf
        ml = (clf.proba(list(X[te])) >= 0.5).astype(int)
        full = [int(shield.scan(t).blocked) for t in X[te]]
        cms["ml_only"] += confusion_matrix(y[te], ml, labels=[0, 1])
        cms["promptshield"] += confusion_matrix(y[te], full, labels=[0, 1])
    return {k: (_metrics(cm), cm.tolist()) for k, cm in cms.items()}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("-o", "--output", default=str(DEFAULT_MODEL))
    a = p.parse_args()
    print("5-fold cross-validation, grouped by template (test phrasings are never seen in training):")
    for name, (m, cm) in evaluate().items():
        print(f"  {name:<13} accuracy={m['accuracy']:.3f} precision={m['precision']:.3f} "
              f"recall={m['recall']:.3f} FPR={m['false_positive_rate']:.3f}  [[TN, FP], [FN, TP]]={cm}")
    rows = build()
    InjectionClassifier().fit([r[0] for r in rows], [r[1] for r in rows]).save(a.output)
    print(f"Final model trained on all {len(rows)} examples -> {a.output}")


if __name__ == "__main__":
    main()
