"""VulnGuard AI - Model Evaluation Utilities"""
import json
import logging
import numpy as np
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

logger = logging.getLogger(__name__)

DEFAULT_LABELS = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']


class ComparisonResult(dict):
    """Comparison result container supporting both dict access and tuple unpacking."""

    def __init__(self, best_model_name, best_metrics, all_models=None):
        super().__init__({
            'best_model_name': best_model_name,
            'best_metrics': best_metrics,
            'all_models': all_models or {}
        })
        self.best_model_name = best_model_name
        self.best_metrics = best_metrics
        self.all_models = all_models or {}

    def __iter__(self):
        return iter((self.best_model_name, self.best_metrics))


def evaluate_model(model, X_test, y_test, model_name="Model", labels=None):
    """
    Calculate comprehensive evaluation metrics for a trained classifier.

    Args:
        model: Trained scikit-learn classifier
        X_test: Test features (vectorized or raw, as expected by model)
        y_test: True class labels
        model_name: Name of the model (e.g. 'LogisticRegression')
        labels: Optional ordered list of class labels (defaults to LOW, MEDIUM, HIGH, CRITICAL)

    Returns:
        dict: Evaluation metrics containing accuracy, precision, recall, F1,
              confusion matrix, and classification report.
    """
    if labels is None:
        labels = list(DEFAULT_LABELS)

    # Ensure class labels from y_test are present in labels list
    unique_test_labels = list(np.unique(y_test))
    for lbl in unique_test_labels:
        if lbl not in labels:
            labels.append(lbl)

    # Predict classes
    y_pred = model.predict(X_test)

    # Calculate metrics
    acc = float(accuracy_score(y_test, y_pred))
    prec_macro = float(precision_score(y_test, y_pred, average='macro', zero_division=0))
    rec_macro = float(recall_score(y_test, y_pred, average='macro', zero_division=0))
    f1_mac = float(f1_score(y_test, y_pred, average='macro', zero_division=0))

    prec_weighted = float(precision_score(y_test, y_pred, average='weighted', zero_division=0))
    rec_weighted = float(recall_score(y_test, y_pred, average='weighted', zero_division=0))
    f1_wt = float(f1_score(y_test, y_pred, average='weighted', zero_division=0))

    # Confusion matrix
    cm = confusion_matrix(y_test, y_pred, labels=labels)
    cm_list = cm.tolist() if hasattr(cm, 'tolist') else list(cm)

    # Classification report
    clf_report = classification_report(
        y_test,
        y_pred,
        labels=labels,
        output_dict=True,
        zero_division=0
    )

    metrics_dict = {
        'model_name': model_name,
        'accuracy': round(acc, 4),
        'precision_macro': round(prec_macro, 4),
        'recall_macro': round(rec_macro, 4),
        'f1_macro': round(f1_mac, 4),
        'precision_weighted': round(prec_weighted, 4),
        'recall_weighted': round(rec_weighted, 4),
        'f1_weighted': round(f1_wt, 4),
        'confusion_matrix': cm_list,
        'classification_report': clf_report,
        'labels': labels,
        'test_samples': int(len(y_test))
    }

    logger.info(
        f"Evaluated {model_name} - Accuracy: {acc:.4f}, F1-Macro: {f1_mac:.4f}, "
        f"Precision: {prec_macro:.4f}, Recall: {rec_macro:.4f}"
    )

    return metrics_dict


def compare_models(results_dict):
    """
    Compare multiple evaluated models and determine the best-performing model.

    The primary selection criterion is F1-Macro score (essential for imbalanced security
    severity classes), with Accuracy used as a tie-breaker.

    Args:
        results_dict: Dictionary mapping model names to their evaluation metrics dicts,
                      or a list of evaluation metric dicts.

    Returns:
        ComparisonResult: Object with best_model_name, best_metrics, and all_models,
                          unpackable as (best_model_name, best_metrics).
    """
    if not results_dict:
        raise ValueError("Cannot compare empty model results")

    # Normalize input into a dictionary of {model_name: metrics}
    normalized = {}
    if isinstance(results_dict, list):
        for item in results_dict:
            name = item.get('model_name', f"Model_{len(normalized)+1}")
            normalized[name] = item
    elif isinstance(results_dict, dict):
        normalized = dict(results_dict)
    else:
        raise TypeError("results_dict must be a dict or list of metric dictionaries")

    # Rank models by f1_macro (descending), then accuracy (descending)
    ranked = sorted(
        normalized.items(),
        key=lambda kv: (
            kv[1].get('f1_macro', 0.0),
            kv[1].get('accuracy', 0.0)
        ),
        reverse=True
    )

    best_name, best_metrics = ranked[0]
    logger.info(
        f"Best model selected: {best_name} (F1-Macro: {best_metrics.get('f1_macro', 0.0)}, "
        f"Accuracy: {best_metrics.get('accuracy', 0.0)})"
    )

    return ComparisonResult(best_name, best_metrics, normalized)
