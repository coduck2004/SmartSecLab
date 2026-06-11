
from __future__ import annotations

import os
# Must be set before sklearn is imported so joblib worker processes inherit it
os.environ["PYTHONWARNINGS"] = "ignore"

import difflib
import re
import sqlite3
import time
import warnings
from pathlib import Path

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import scipy.sparse as sp

from sklearn.base import clone
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import (
    AdaBoostClassifier,
    ExtraTreesClassifier,
    GradientBoostingClassifier,
    HistGradientBoostingClassifier,
    RandomForestClassifier,
)
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression, RidgeClassifier, SGDClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.naive_bayes import ComplementNB, MultinomialNB
from sklearn.neighbors import KNeighborsClassifier
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import MaxAbsScaler
from sklearn.svm import LinearSVC
from sklearn.tree import DecisionTreeClassifier

warnings.filterwarnings("ignore", category=UserWarning)
warnings.filterwarnings("ignore", category=FutureWarning)



# Paths and CV configuration

DB_PATH = Path("data/processed/cve_commits.db")
OUTPUT_DIR = Path("src/machine_learning/output/global")
MODEL_DIR = Path("src/machine_learning/models/global")

# Number of context lines kept around each changed line
CONTEXT_WINDOW = 3
# Cap on identical (code, label) rows so a few repeated boilerplate lines
# don't dominate the training set
MAX_ROWS_PER_CODE_LABEL = 5
N_FOLDS = 5
RANDOM_STATE = 42



# Lines that carry no signal get filtered out before training so the model doesn't learn noise
_TRIVIAL = {"{", "}", "(", ")", "[", "]", ";", ",", "else", "try",
            "finally", "pass", "break", "continue", "default", "case"}
_COMMENT = ("#", "//", "/*", "*", "*/", "--")
_IMPORT = re.compile(r"^(from|import|using|package|namespace)\b")
# Matches identifiers and common operators — keeps them as separate tokens
_TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|==|!=|<=|>=|&&|\|\||[-+*/%<>]=")


# Function: collapse whitespace and trim a line
def normalize_line(s: str) -> str:
    return re.sub(r"\s+", " ", s.strip())


# Function: tokenize source code so TfidfVectorizer keeps operators as tokens
def code_tokenizer(s: str) -> list[str]:
    return _TOKEN.findall(s or "")


# Function: decide whether a line is too trivial to be useful training data
def is_noise(line: str) -> bool:
    if not line:
        return True
    # Drop lines that are just brackets, single keywords, comments or imports
    if line in _TRIVIAL or line.startswith(_COMMENT) or _IMPORT.match(line):
        return True
    # Very short or long lines
    if len(line) < 4 or len(line) > 300:
        return True
    # Lines made only of punctuation
    if re.fullmatch(r"[\W_]+", line):
        return True
    # Lines made up of a single token
    return len(code_tokenizer(line)) < 2



# Hand-crafted binary features. Each pattern catches a specific class of
# behaviour relevant to common vulnerability types — XSS, SQLi, command
# injection, path traversal, etc.
_PATTERNS = {
    "has_user_input": re.compile(
        r"\$_(?:POST|GET|REQUEST|COOKIE|FILES|SERVER)\b"
        r"|req(?:uest)?\.(?:body|query|params|cookies|headers)"
        r"|request\.(?:GET|POST|args|form|json|data|cookies|headers)"
        r"|\binput\s*\(|getParameter\s*\(|@RequestParam|\bargv\["
        r"|\bgets\s*\(|fgets\s*\(|scanf\s*\("
    ),
    "has_sanitizer": re.compile(
        r"\b(?:htmlspecialchars|htmlentities|escapeshellarg|escapeshellcmd"
        r"|strip_tags|filter_var|mysqli_real_escape_string|addslashes"
        r"|escape_html|escapeHtml|html_escape|sanitize|prepare(?:Statement)?"
        r"|bind(?:Param|Value)|encodeURIComponent|encodeURI|urlencode"
        r"|textContent|createTextNode|appendChild"
        r"|esc_(?:html|attr|sql|js|url|textarea))\b"
    ),
    "has_dangerous_sink": re.compile(
        r"\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write"
        r"|dangerouslySetInnerHTML|eval\s*\(|exec\s*\(|system\s*\("
        r"|popen\s*\(|shell_exec\s*\(|passthru\s*\(|unserialize"
        r"|pickle\.loads?|os\.system|subprocess\.(?:call|Popen|run)"
        r"|Runtime\.getRuntime\(\)\.exec|new\s+Function)\b"
    ),
    "has_string_concat": re.compile(
        r"\+\s*['\"]|['\"]\s*\+|\.\s*\$|\$\{[^}]*\}"
        r"|f['\"][^'\"]*\{|sprintf\s*\(|format\s*\("
    ),
    "has_sql_keyword": re.compile(
        r"\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|UNION|WHERE|FROM|JOIN|INTO)\b",
        re.IGNORECASE,
    ),
    "has_path_traversal": re.compile(
        r"\.\./|\.\.\\\\|file_get_contents\s*\(\s*\$|fopen\s*\(\s*\$"
        r"|require(?:_once)?\s*\(\s*\$|include(?:_once)?\s*\(\s*\$"
    ),
}
_BINARY_NAMES = list(_PATTERNS.keys())


# Function: turn a line of code into the 6 binary expert features
def binary_features(text: str) -> list[int]:
    if not isinstance(text, str):
        return [0] * len(_BINARY_NAMES)
    return [int(bool(p.search(text))) for p in _PATTERNS.values()]



# Function: load vulnerable/patched function pairs from the database
def load_pairs(path: Path) -> pd.DataFrame:
    conn = sqlite3.connect(str(path))
    df = pd.read_sql_query(
        """
        SELECT vuln_function, patch_function
        FROM functions
        WHERE vuln_function IS NOT NULL AND patch_function IS NOT NULL
        """,
        conn,
    )
    conn.close()
    # Drop duplicate function pairs
    df = df.drop_duplicates(subset=["vuln_function", "patch_function"]).reset_index(drop=True)
    return df


# Function: for each changed line, return the line plus lines of context
def extract_with_context(vuln: str, patch: str, window: int = CONTEXT_WINDOW) -> list[dict]:
    if not isinstance(vuln, str) or not isinstance(patch, str):
        return []
    v_lines = vuln.splitlines()
    p_lines = patch.splitlines()
    matcher = difflib.SequenceMatcher(a=v_lines, b=p_lines)
    out = []
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        # Removed lines become "vulnerable" training rows
        if tag in {"replace", "delete"}:
            for i in range(i1, i2):
                s, e = max(0, i - window), min(len(v_lines), i + window + 1)
                out.append({"code": v_lines[i], "windowed": " \n ".join(v_lines[s:e]), "label": 0})
        # Added lines become "patched" training rows
        if tag in {"replace", "insert"}:
            for j in range(j1, j2):
                s, e = max(0, j - window), min(len(p_lines), j + window + 1)
                out.append({"code": p_lines[j], "windowed": " \n ".join(p_lines[s:e]), "label": 1})
    return out


# Function: builds the line-level dataset from function pairs
def build_dataset(df: pd.DataFrame) -> pd.DataFrame:
    rows = []
    for pair_id, row in df.iterrows():
        examples = extract_with_context(row["vuln_function"], row["patch_function"])
        seen = set()
        kept = []
        for ex in examples:
            n = normalize_line(ex["code"])
            if is_noise(n):
                continue
            # Skip duplicate (code, label) pairs within the same function pair
            key = (n, ex["label"])
            if key in seen:
                continue
            seen.add(key)
            kept.append({"pair_id": pair_id, "code": n, "windowed": ex["windowed"], "label": ex["label"]})
        # Only keep pairs that produced both vulnerable and patched examples —
        # one-sided pairs add no learning signal
        labels = {ex["label"] for ex in kept}
        if 0 in labels and 1 in labels:
            rows.extend(kept)

    out = pd.DataFrame(rows)
    if out.empty:
        raise ValueError("Ingen brukbare rader.")
    out = out.drop_duplicates(subset=["pair_id", "code", "label"]).copy()

    # If the same line appears as both vulnerable and patched anywhere in the
    # dataset, drop it — keeping it would directly contradict the labels
    conflict = out.groupby("code")["label"].nunique().loc[lambda s: s > 1].index
    if len(conflict):
        out = out.loc[~out["code"].isin(conflict)].copy()

    # Cap repetition of identical (code, label) pairs to limit dominance of boilerplate
    rank = out.groupby(["code", "label"]).cumcount()
    out = out.loc[rank < MAX_ROWS_PER_CODE_LABEL].reset_index(drop=True)
    return out



# Function: combine TF-IDF features with the binary expert features
def build_features(text_series: pd.Series, vec, fit: bool) -> sp.csr_matrix:
    # fit=True only on training data inside each CV fold — prevents leakage
    if fit:
        word_X = vec.fit_transform(text_series)
    else:
        word_X = vec.transform(text_series)
    binary_arr = np.array([binary_features(t) for t in text_series], dtype=float)
    # hstack puts TF-IDF columns and binary feature columns side by side
    return sp.hstack([word_X, sp.csr_matrix(binary_arr)], format="csr")



# Function: build the dictionary of classifiers to compare
# Same 15 models as the per-CWE file so results are directly comparable
def get_models() -> dict:
    return {
        "Dummy": DummyClassifier(strategy="most_frequent", random_state=RANDOM_STATE),
        "LogisticRegression": LogisticRegression(max_iter=2000, class_weight="balanced"),
        "LinearSVC": LinearSVC(max_iter=2000, class_weight="balanced"),
        "RidgeClassifier": RidgeClassifier(class_weight="balanced"),
        "SGDClassifier": SGDClassifier(loss="hinge", max_iter=2000, random_state=RANDOM_STATE),
        "MultinomialNB": MultinomialNB(),
        "ComplementNB": ComplementNB(),
        "DecisionTree": DecisionTreeClassifier(max_depth=20, class_weight="balanced", random_state=RANDOM_STATE),
        "KNeighbors": KNeighborsClassifier(n_neighbors=5, n_jobs=-1),
        "RandomForest": RandomForestClassifier(n_estimators=200, max_depth=30, n_jobs=-1,
                                               class_weight="balanced", random_state=RANDOM_STATE),
        "ExtraTrees": ExtraTreesClassifier(n_estimators=200, max_depth=30, n_jobs=-1,
                                           class_weight="balanced", random_state=RANDOM_STATE),
        "GradientBoosting": GradientBoostingClassifier(n_estimators=100, max_depth=5, random_state=RANDOM_STATE),
        "HistGradientBoosting": HistGradientBoostingClassifier(max_iter=200, random_state=RANDOM_STATE),
        "AdaBoost": AdaBoostClassifier(n_estimators=100, random_state=RANDOM_STATE),
        "MLP": MLPClassifier(hidden_layer_sizes=(64,), max_iter=300,
                             random_state=RANDOM_STATE, early_stopping=True),
    }



# Function: run StratifiedGroupKFold cross-validation for one model
# Grouping on pair_id ensures no function pair leaks across train and validation
def cv_evaluate(model, df: pd.DataFrame, n_folds: int) -> tuple[dict, np.ndarray, np.ndarray]:
    y = df["label"].to_numpy()
    groups = df["pair_id"].to_numpy()
    skf = StratifiedGroupKFold(n_splits=n_folds, shuffle=True, random_state=RANDOM_STATE)

    f1s, accs, precs, recs = [], [], [], []
    all_true, all_pred = [], []
    for tr, va in skf.split(np.zeros(len(df)), y, groups=groups):
        # New vectorizer and scaler inside each fold — fit only on the training split
        vec = TfidfVectorizer(
            tokenizer=code_tokenizer, token_pattern=None,
            max_features=5000, ngram_range=(1, 2), min_df=2, sublinear_tf=True,
        )
        scaler = MaxAbsScaler()
        X_tr = scaler.fit_transform(build_features(df.iloc[tr]["windowed"], vec, fit=True))
        X_va = scaler.transform(build_features(df.iloc[va]["windowed"], vec, fit=False))

        m = clone(model)
        try:
            m.fit(X_tr, y[tr])
            yp = m.predict(X_va)
        except TypeError:
            m = clone(model)
            m.fit(X_tr.toarray(), y[tr])
            yp = m.predict(X_va.toarray())
        f1s.append(f1_score(y[va], yp, average="macro", zero_division=0))
        accs.append(accuracy_score(y[va], yp))
        precs.append(precision_score(y[va], yp, average="macro", zero_division=0))
        recs.append(recall_score(y[va], yp, average="macro", zero_division=0))
        
        all_true.extend(y[va])
        all_pred.extend(yp)

    return {
        "f1_mean": float(np.mean(f1s)), "f1_std": float(np.std(f1s)),
        "acc_mean": float(np.mean(accs)),
        "prec_mean": float(np.mean(precs)),
        "rec_mean": float(np.mean(recs)),
    }, np.array(all_true), np.array(all_pred)



# Function: plot a 2x2 confusion matrix for a single model
def plot_confusion_matrix(y_true, y_pred, model_name: str, output_path: Path):
    cm = confusion_matrix(y_true, y_pred)
    fig, ax = plt.subplots(figsize=(5, 4))
    im = ax.imshow(cm, cmap="Blues")
    ax.set_xticks([0, 1], ["vulnerable", "patched"])
    ax.set_yticks([0, 1], ["vulnerable", "patched"])
    ax.set_xlabel("Predikert")
    ax.set_ylabel("Faktisk")
    ax.set_title(f"Confusion Matrix — {model_name}")
    for i in range(2):
        for j in range(2):
            ax.text(j, i, cm[i, j], ha="center", va="center",
                    color="white" if cm[i, j] > cm.max() / 2 else "black")
    fig.colorbar(im)
    fig.tight_layout()
    fig.savefig(output_path, dpi=120)
    plt.close(fig)


# Function: plot a horizontal bar chart comparing all models on F1
def plot_model_comparison(results_df: pd.DataFrame, output_path: Path):
    df = results_df.sort_values("f1_mean", ascending=True)
    fig, ax = plt.subplots(figsize=(10, max(5, len(df) * 0.4)))
    ax.barh(df["model"], df["f1_mean"], color="steelblue", edgecolor="black")
    ax.set_xlabel("F1 (macro) — 5-fold GroupKFold CV")
    ax.set_title("Modell-sammenligning (linjenivå, global)")
    ax.set_xlim(0, 1)
    ax.grid(axis="x", alpha=0.3)
    for i, (_, row) in enumerate(df.iterrows()):
        ax.text(row["f1_mean"] + 0.01, i, f"{row['f1_mean']:.3f}", va="center")
    fig.tight_layout()
    fig.savefig(output_path, dpi=120)
    plt.close(fig)



# Function: main entry point — load data, train every model, save the best
def main():
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    print(f"Laster datasett fra {DB_PATH}...")
    raw = load_pairs(DB_PATH)
    print(f"  Funksjons-par: {len(raw)}")

    df = build_dataset(raw)
    print(f"  Linjenivå-rader: {len(df)} ({df['label'].value_counts().to_dict()})")
    print(f"  Unike par etter filtrering: {df['pair_id'].nunique()}\n")

    models = get_models()
    print(f"Trener {len(models)} modeller med {N_FOLDS}-fold StratifiedGroupKFold CV...\n")
    print(f"{'Modell':<22} {'CV F1':<14} {'CV Acc':<10} {'Tid':<8}")
    print("-" * 60)

    all_results = []
    for name, model in models.items():
        t0 = time.time()
        try:
            metrics, y_true, y_pred = cv_evaluate(model, df, N_FOLDS)
            elapsed = time.time() - t0
            all_results.append({"model": name, **metrics, "time_sec": round(elapsed, 1)})
            plot_confusion_matrix(y_true, y_pred, name, OUTPUT_DIR / f"confusion_{name}.png")
            print(f"{name:<22} "
                  f"{metrics['f1_mean']:.3f}±{metrics['f1_std']:.3f}   "
                  f"{metrics['acc_mean']:<10.3f} "
                  f"{elapsed:.1f}s")
        except Exception as e:
            print(f"{name:<22} FEILET: {e}")

    results_df = pd.DataFrame(all_results).sort_values("f1_mean", ascending=False).reset_index(drop=True)
    results_df.to_csv(OUTPUT_DIR / "results.csv", index=False)
    plot_model_comparison(results_df, OUTPUT_DIR / "model_comparison.png")

    print("\n" + "=" * 70)
    print("RESULTATTABELL (sortert på CV F1)")
    print("=" * 70)
    print(results_df.to_string(index=False))

    # Retrain the best model on the full dataset and persist it so predict() can use it
    best_name = results_df.iloc[0]["model"]
    print(f"\nTrener beste modell ({best_name}) på all data for lagring...")
    final_vec = TfidfVectorizer(
        tokenizer=code_tokenizer, token_pattern=None,
        max_features=5000, ngram_range=(1, 2), min_df=2, sublinear_tf=True,
    )
    final_scaler = MaxAbsScaler()
    X_full = final_scaler.fit_transform(build_features(df["windowed"], final_vec, fit=True))
    y_full = df["label"].to_numpy()
    best_model = clone(get_models()[best_name])
    try:
        best_model.fit(X_full, y_full)
    except TypeError:
        best_model.fit(X_full.toarray(), y_full)

    joblib.dump(best_model, MODEL_DIR / "best_model.joblib")
    joblib.dump(final_vec, MODEL_DIR / "vectorizer.joblib")
    joblib.dump(final_scaler, MODEL_DIR / "scaler.joblib")
    with open(MODEL_DIR / "best_model_name.txt", "w") as f:
        f.write(best_name)
    print(f"Beste modell lagret: {MODEL_DIR}/best_model.joblib")
    print(f"Resultater lagret: {OUTPUT_DIR}/results.csv")



# Function: classify a single code snippet using the saved best model
def predict(code_snippet: str):
    model = joblib.load(MODEL_DIR / "best_model.joblib")
    vectorizer = joblib.load(MODEL_DIR / "vectorizer.joblib")
    scaler = joblib.load(MODEL_DIR / "scaler.joblib")
    text_series = pd.Series([code_snippet])
    X = scaler.transform(build_features(text_series, vectorizer, fit=False))
    try:
        pred = int(model.predict(X)[0])
    except TypeError:
        pred = int(model.predict(X.toarray())[0])
    label = "patched" if pred == 1 else "vulnerable"
    return label


if __name__ == "__main__":
    main()
