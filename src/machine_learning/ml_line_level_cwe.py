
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
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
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
OUTPUT_DIR = Path("src/machine_learning/output/per_cwe")

# Number of context lines kept around each changed line
CONTEXT_WINDOW = 3
# CWEs with fewer pairs than this are skipped — splits get unreliable below ~25
MIN_PAIRS_PER_CWE = 25
# Cap on identical (code, label) rows to prevent boilerplate from dominating
MAX_ROWS_PER_CODE_LABEL = 5
N_FOLDS = 5
RANDOM_STATE = 42



# Lines that carry no signal: braces, single keywords, comments, imports.
# These get filtered out before training so the model doesn't learn noise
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


# Function: decide whether a line is too trivial to be used for training data
def is_noise(line: str) -> bool:
    if not line:
        return True
    # Drop lines that are just brackets, single keywords, comments or imports
    if line in _TRIVIAL or line.startswith(_COMMENT) or _IMPORT.match(line):
        return True
    # Drops very short or absurdly long lines
    if len(line) < 4 or len(line) > 300:
        return True
    # Drops lines made only of punctuation
    if re.fullmatch(r"[\W_]+", line):
        return True
    # A single token (e.g. a bare variable name) is also too thin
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
    # Non-string input (NaN, None) gets a vector of zeros
    if not isinstance(text, str):
        return [0] * len(_BINARY_NAMES)
    return [int(bool(p.search(text))) for p in _PATTERNS.values()]



# Function: load function pairs with their CWE label from the database
def load_pairs(path: Path) -> pd.DataFrame:
    conn = sqlite3.connect(str(path))
    # Joins functions -> cve_commit -> cve so each pair carries its CWE
    df = pd.read_sql_query(
        """
        SELECT f.vuln_function, f.patch_function, c.cwe
        FROM functions f
        JOIN cve_commit cc
            ON f.repo_url = cc.repo_url AND f.commit_sha = cc.commit_sha
        JOIN cve c ON cc.cve_id = c.cve_id
        WHERE f.vuln_function IS NOT NULL AND f.patch_function IS NOT NULL
        """,
        conn,
    )
    conn.close()
    # Drop duplicate function pairs — same code shouldn't count twice
    df = df.drop_duplicates(subset=["vuln_function", "patch_function"]).reset_index(drop=True)
    return df


# Function: pull a clean CWE-NNN id out of the raw CWE string
# The cve table stores values like "CWE-79" or sometimes longer phrases
# we only want the canonical id
def normalize_cwe(cwe):
    if not isinstance(cwe, str):
        return None
    m = re.search(r"CWE-\d+", cwe)
    return m.group(0) if m else None


# Function: for each changed line, return the line plus N lines of context
def extract_with_context(vuln: str, patch: str, window: int = CONTEXT_WINDOW) -> list[dict]:
    if not isinstance(vuln, str) or not isinstance(patch, str):
        return []
    v_lines = vuln.splitlines()
    p_lines = patch.splitlines()
    # SequenceMatcher gives us per-line diff opcodes (replace/delete/insert/equal)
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


# Function: build the dataset, attaching a CWE to every row
def build_dataset(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    df["cwe"] = df["cwe"].apply(normalize_cwe)
    # Pairs with no parseable CWE can't be assigned to a per-CWE model
    df = df.dropna(subset=["cwe"]).reset_index(drop=True)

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
            kept.append({"pair_id": pair_id, "cwe": row["cwe"], "code": n,
                         "windowed": ex["windowed"], "label": ex["label"]})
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
# Same 15 models as the global file so results are directly comparable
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



# Function: run StratifiedGroupKFold cross-validation for one model on one CWE
# Grouping on pair_id ensures no function pair leaks across train and validation.
# Returns None if the CWE has too few pairs to split safely
def cv_evaluate(model, sub: pd.DataFrame, n_folds: int) -> dict | None:
    n_pairs = sub["pair_id"].nunique()
    # Need at least 2 folds, and we want roughly 2 pairs per fold
    n_splits = min(n_folds, n_pairs // 2)
    if n_splits < 2:
        return None

    y = sub["label"].to_numpy()
    groups = sub["pair_id"].to_numpy()
    skf = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=RANDOM_STATE)

    f1s, accs, precs, recs = [], [], [], []
    for tr, va in skf.split(np.zeros(len(sub)), y, groups=groups):
        # New vectorizer and scaler inside each fold — fit only on the training split
        vec = TfidfVectorizer(
            tokenizer=code_tokenizer, token_pattern=None,
            max_features=5000, ngram_range=(1, 2), min_df=2, sublinear_tf=True,
        )
        scaler = MaxAbsScaler()
        X_tr = scaler.fit_transform(build_features(sub.iloc[tr]["windowed"], vec, fit=True))
        X_va = scaler.transform(build_features(sub.iloc[va]["windowed"], vec, fit=False))

        m = clone(model)
        # Some sklearn models can't handle sparse input — fall back to dense
        try:
            m.fit(X_tr, y[tr])
            yp = m.predict(X_va)
        except TypeError:
            m.fit(X_tr.toarray(), y[tr])
            yp = m.predict(X_va.toarray())
        f1s.append(f1_score(y[va], yp, average="macro", zero_division=0))
        accs.append(accuracy_score(y[va], yp))
        precs.append(precision_score(y[va], yp, average="macro", zero_division=0))
        recs.append(recall_score(y[va], yp, average="macro", zero_division=0))

    return {
        "f1_mean": float(np.mean(f1s)), "f1_std": float(np.std(f1s)),
        "acc_mean": float(np.mean(accs)),
        "prec_mean": float(np.mean(precs)),
        "rec_mean": float(np.mean(recs)),
    }



# Function: plot the best per-CWE F1 scores as a horizontal bar chart
def plot_best_per_cwe(best_df: pd.DataFrame, output_path: Path):
    df = best_df.sort_values("f1_mean", ascending=True)
    fig, ax = plt.subplots(figsize=(10, max(6, len(df) * 0.3)))
    # Bar labels combine CWE id with the model that won for that CWE
    labels = df["cwe"] + " (" + df["model"] + ")"
    ax.barh(labels, df["f1_mean"], color="darkgreen", edgecolor="black")
    ax.set_xlabel("Beste CV F1 per CWE")
    ax.set_title("Beste modell per CWE — linjenivå")
    ax.set_xlim(0, 1)
    ax.grid(axis="x", alpha=0.3)
    fig.tight_layout()
    fig.savefig(output_path, dpi=120)
    plt.close(fig)



# Function: Main, train every model on every qualifying CWE
def main():
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    print(f"Laster datasett fra {DB_PATH}...")
    raw = load_pairs(DB_PATH)
    print(f"  Funksjons-par: {len(raw)}")
    df = build_dataset(raw)
    print(f"  Linjenivå-rader: {len(df)} på tvers av {df['cwe'].nunique()} CWE-er\n")

    # Keep only CWEs that meet the minimum pair count
    cwe_counts = df.groupby("cwe")["pair_id"].nunique().sort_values(ascending=False)
    qualified = cwe_counts[cwe_counts >= MIN_PAIRS_PER_CWE].index.tolist()
    print(f"Kvalifiserte CWE-er (>= {MIN_PAIRS_PER_CWE} par): {len(qualified)}\n")

    models = get_models()
    all_results = []

    for cwe in qualified:
        sub = df[df["cwe"] == cwe].reset_index(drop=True)
        # Skip CWEs that ended up with only one class after filtering
        if sub["label"].nunique() < 2:
            continue
        print(f"=== {cwe} ({sub['pair_id'].nunique()} par, {len(sub)} linjer) ===")
        for name, model in models.items():
            t0 = time.time()
            try:
                metrics = cv_evaluate(model, sub, N_FOLDS)
                if metrics is None:
                    continue
                elapsed = time.time() - t0
                all_results.append({
                    "cwe": cwe, "model": name,
                    "n_pairs": int(sub["pair_id"].nunique()),
                    "n_samples": len(sub),
                    **metrics, "time_sec": round(elapsed, 1),
                })
                print(f"  {name:<22} F1={metrics['f1_mean']:.3f}±{metrics['f1_std']:.3f}  "
                      f"Acc={metrics['acc_mean']:.3f}  ({elapsed:.1f}s)")
            except Exception as e:
                print(f"  {name:<22} FEILET: {e}")
        print()

    results_df = pd.DataFrame(all_results)
    results_df.to_csv(OUTPUT_DIR / "results.csv", index=False)

    # Pick the best model per CWE (idxmax on f1_mean within each group)
    best = (results_df.loc[results_df.groupby("cwe")["f1_mean"].idxmax()]
                      .sort_values("f1_mean", ascending=False)
                      .reset_index(drop=True))
    best.to_csv(OUTPUT_DIR / "best_per_cwe.csv", index=False)
    plot_best_per_cwe(best, OUTPUT_DIR / "best_per_cwe.png")

    print("=" * 70)
    print("BESTE MODELL PER CWE (sortert på CV F1)")
    print("=" * 70)
    print(best[["cwe", "model", "n_pairs", "n_samples", "f1_mean", "f1_std", "acc_mean"]]
          .to_string(index=False))

    print(f"\nAlle resultater: {OUTPUT_DIR}/results.csv")
    print(f"Beste per CWE: {OUTPUT_DIR}/best_per_cwe.csv")
    print(f"Sammenligningsplot: {OUTPUT_DIR}/best_per_cwe.png")


if __name__ == "__main__":
    main()
