"""ML classifier: TF-IDF (word + character n-grams) with logistic regression."""
import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion, Pipeline
from .heuristics import normalize


def _prep(text):
    return normalize(text).lower()


def make_pipeline():
    feats = FeatureUnion([
        ("word", TfidfVectorizer(ngram_range=(1, 2), min_df=1, sublinear_tf=True, preprocessor=_prep)),
        ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=2, sublinear_tf=True,
                                 preprocessor=_prep)),
    ])
    return Pipeline([("features", feats),
                     ("clf", LogisticRegression(C=4.0, max_iter=2000, class_weight="balanced"))])


class InjectionClassifier:
    def __init__(self, pipeline=None):
        self.pipe = pipeline or make_pipeline()

    def fit(self, texts, labels):
        self.pipe.fit(texts, labels)
        return self

    def proba(self, texts):
        return self.pipe.predict_proba(texts)[:, 1]

    def save(self, path):
        joblib.dump(self.pipe, path)

    @classmethod
    def load(cls, path):
        return cls(joblib.load(path))
