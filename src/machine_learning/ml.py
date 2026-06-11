
from __future__ import annotations
 
import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
 
 
# patcher tokenizer-konfig før lasting
 
def _fix_codet5_tokenizer_config() -> str:
    
    from huggingface_hub import snapshot_download
    import json
    from pathlib import Path

    local_dir = str(DEFAULT_MODEL_DIR.parent / "codet5p_base")
    Path(local_dir).mkdir(parents=True, exist_ok=True)

    snapshot_download(DEFAULT_MODEL_NAME, local_dir=local_dir)

    cfg_path = Path(local_dir) / "tokenizer_config.json"
    with open(cfg_path) as f:
        cfg = json.load(f)
    if not isinstance(cfg.get("extra_special_tokens"), list):
        cfg["extra_special_tokens"] = []
        with open(cfg_path, "w") as f:
            json.dump(cfg, f)

    return local_dir
 
 
# ---------------------------------------------------------------------------
# Lazy imports
# ---------------------------------------------------------------------------
 
def _import_torch():
    import torch
    return torch
 
 
def _import_transformers():
    from transformers import (
        AutoTokenizer,
        AutoModelForSeq2SeqLM,
        Seq2SeqTrainer,
        Seq2SeqTrainingArguments,
        DataCollatorForSeq2Seq,
    )
    return AutoTokenizer, AutoModelForSeq2SeqLM, Seq2SeqTrainer, Seq2SeqTrainingArguments, DataCollatorForSeq2Seq
 
 
def _import_datasets():
    from datasets import Dataset, DatasetDict
    return Dataset, DatasetDict
 
 
# ---------------------------------------------------------------------------
# Konstanter
# ---------------------------------------------------------------------------
 
DEFAULT_MODEL_NAME = "Salesforce/codet5p-220m"
MAX_SOURCE_LEN = 512
MAX_TARGET_LEN = 512
TASK_PREFIX = "fix vulnerability: "
 
# Grense for whitespace-tokens: 360 ws ≈ 504 BPE-tokens med x1.4 subword-faktor.
# Gir trygg margin under 512-grensen til CodeT5+ sin encoder/decoder.
_MAX_WS_TOKENS = 360
 
# ---------------------------------------------------------------------------
# Standardstier for prosjektet
# ---------------------------------------------------------------------------
 
DEFAULT_DB_PATH = Path("data/processed/cve_commits.db")
DEFAULT_MODEL_DIR = Path("data/machine_learning/patch_model")
 
 
# ---------------------------------------------------------------------------
# Datakvalitetsfilter
# ---------------------------------------------------------------------------
 
def is_clean_pair(vuln: str, patch: str) -> bool:
   
    vuln_tokens = vuln.split()
    patch_tokens = patch.split()
 
    # For kort — for lite kontekst til meningsfull trening
    if len(vuln_tokens) < 5 or len(patch_tokens) < 5:
        return False
 
    # Over estimert BPE-grense — vil bli truncated og miste semantikk
    if len(vuln_tokens) > _MAX_WS_TOKENS or len(patch_tokens) > _MAX_WS_TOKENS:
        return False
 
    # Nær-null diff — modellen lærer ingenting av disse
    if (
        vuln[:50] == patch[:50]
        and abs(len(vuln) - len(patch)) < 3
    ):
        return False
 
    # Minifisert kode — én lang linje uten struktur
    if vuln.count("\n") < 2 and len(vuln) > 300:
        return False
 
    return True
 
 
# ---------------------------------------------------------------------------
# Datalaget
# ---------------------------------------------------------------------------
 
@dataclass
class FunctionPair:
    """Ett sårbar → patched treningseksempel."""
    vuln_code: str
    patch_code: str
    method_name: str = ""
    file_path: str = ""
 
 
def load_pairs_from_db(db_path: str) -> list[FunctionPair]:
   
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute(
     
    )
    raw_rows = cur.fetchall()
    conn.close()
 
    pairs = [
        FunctionPair(
            vuln_code=r[0],
            patch_code=r[1],
            method_name=r[2] or "",
            file_path=r[3] or "",
        )
        for r in raw_rows
        if is_clean_pair(r[0], r[1])
    ]
 
    print(
        f"Loaded {len(pairs)} clean pairs "
        f"({len(raw_rows) - len(pairs)} filtered out) from {db_path}"
    )
    return pairs
 
 
# ---------------------------------------------------------------------------
# Datasettforberedelse
# ---------------------------------------------------------------------------
 
def build_hf_datasets(pairs: list[FunctionPair],
                      test_ratio: float = 0.1,
                      val_ratio: float = 0.1,
                      seed: int = 42):
   
    Dataset, DatasetDict = _import_datasets()
 
    records = [
        {"input_text": TASK_PREFIX + p.vuln_code, "target_text": p.patch_code}
        for p in pairs
    ]
 
    full_ds = Dataset.from_list(records)
 
    split1 = full_ds.train_test_split(test_size=test_ratio, seed=seed)
    split2 = split1["train"].train_test_split(
        test_size=val_ratio / (1 - test_ratio), seed=seed
    )
 
    ds = DatasetDict({
        "train": split2["train"],
        "validation": split2["test"],
        "test": split1["test"],
    })
 
    print(f"Dataset sizes  →  train: {len(ds['train'])}"
          f"  val: {len(ds['validation'])}"
          f"  test: {len(ds['test'])}")
    return ds
 
 
def tokenize_dataset(ds, tokenizer, max_source=MAX_SOURCE_LEN,
                     max_target=MAX_TARGET_LEN):
  
 
    def _tokenize(batch):
        model_inputs = tokenizer(
            batch["input_text"],
            max_length=max_source,
            truncation=True,
            padding="max_length",
        )
        labels = tokenizer(
            batch["target_text"],
            max_length=max_target,
            truncation=True,
            padding="max_length",
        )
        labels_ids = labels["input_ids"]
        labels_ids = [
            [(tok if tok != tokenizer.pad_token_id else -100) for tok in seq]
            for seq in labels_ids
        ]
        model_inputs["labels"] = labels_ids
        return model_inputs
 
    tokenized = ds.map(_tokenize, batched=True, remove_columns=ds["train"].column_names)
    return tokenized
 
 
# ---------------------------------------------------------------------------
# Trening
# ---------------------------------------------------------------------------
 
def train_model(
    db_path: str,
    output_dir: str = "./patch_model",
    model_name: str = DEFAULT_MODEL_NAME,
    epochs: int = 10,
    batch_size: int = 8,
    learning_rate: float = 5e-5,
):
   
    torch = _import_torch()
    (AutoTokenizer, AutoModelForSeq2SeqLM, Seq2SeqTrainer,
     Seq2SeqTrainingArguments, DataCollatorForSeq2Seq) = _import_transformers()
 
    device = "cuda" if torch.cuda.is_available() else "cpu"
    print(f"Device: {device}")
 
    # 1. Last og filtrer data
    pairs = load_pairs_from_db(db_path)
    ds = build_hf_datasets(pairs)
 
    # 2. Tokenizer + modell
    print(f"Loading pre-trained model: {model_name}")
    model_path = _fix_codet5_tokenizer_config()
    tokenizer = AutoTokenizer.from_pretrained(model_path, use_fast=False)
    model = AutoModelForSeq2SeqLM.from_pretrained(model_path).to(device)
 
    tokenized_ds = tokenize_dataset(ds, tokenizer)
    data_collator = DataCollatorForSeq2Seq(tokenizer, model=model)
 
    # 3. Treningsargumenter
    training_args = Seq2SeqTrainingArguments(
        output_dir=output_dir,
        num_train_epochs=epochs,
        per_device_train_batch_size=batch_size,
        per_device_eval_batch_size=batch_size,
        learning_rate=learning_rate,
        weight_decay=0.01,
        warmup_steps=200,
        eval_strategy="epoch",
        save_strategy="epoch",
        save_total_limit=2,
        load_best_model_at_end=True,
        metric_for_best_model="eval_loss",
        predict_with_generate=True,
        generation_max_length=MAX_TARGET_LEN,
        fp16=False,
        logging_steps=50,
        report_to="none",
    )
 
    # 4. Trainer
    trainer = Seq2SeqTrainer(
        model=model,
        args=training_args,
        train_dataset=tokenized_ds["train"],
        eval_dataset=tokenized_ds["validation"],
        data_collator=data_collator,
    )
 
    print("Starting training …")
    trainer.train()
 
    # 5. Lagre modell + tokenizer
    trainer.save_model(output_dir)
    tokenizer.save_pretrained(output_dir)
    print(f"Model saved to {output_dir}/")
 
    # 6. Rask sjekk på ett valideringseksempel
    sample = ds["validation"][0]
    _run_single_prediction(model, tokenizer, sample["input_text"], device)
 
 
# ---------------------------------------------------------------------------
# Inferens
# ---------------------------------------------------------------------------
 
def _run_single_prediction(model, tokenizer, input_text: str,
                            device: str = "cpu") -> str:
   
    torch = _import_torch()
 
    inputs = tokenizer(
        input_text,
        return_tensors="pt",
        max_length=MAX_SOURCE_LEN,
        truncation=True,
        padding="max_length",
    ).to(device)
 
    with torch.no_grad():
        output_ids = model.generate(
            **inputs,
            max_length=MAX_TARGET_LEN,
            num_beams=5,
            early_stopping=True,
        )
 
    prediction = tokenizer.decode(output_ids[0], skip_special_tokens=True)
    print("\n── Generated patch ─────────────────────────────")
    print(prediction)
    print("────────────────────────────────────────────────\n")
    return prediction
 
 
def predict(model_dir: str, vuln_code: str) -> str:
    
    torch = _import_torch()
    AutoTokenizer, AutoModelForSeq2SeqLM, *_ = _import_transformers()
 
    device = "cuda" if torch.cuda.is_available() else "cpu"
 
    model_path = _fix_codet5_tokenizer_config()
    tokenizer = AutoTokenizer.from_pretrained(model_path, use_fast=False)
    model = AutoModelForSeq2SeqLM.from_pretrained(model_path).to(device)
    model.eval()
 
    input_text = TASK_PREFIX + vuln_code
    return _run_single_prediction(model, tokenizer, input_text, device)
 
 
# ---------------------------------------------------------------------------
# Kompilerbarheitssjekk  
# ---------------------------------------------------------------------------

def check_compilability(code: str, lang: str) -> bool | None:
    
    import ast as _ast
    import subprocess as _sp
    import tempfile as _tf
    import os as _os

    if not code or not code.strip():
        return False

    lang = lang.lower().strip()

    try:
        if lang == "python":
            try:
                _ast.parse(code)
                return True
            except SyntaxError:
                return False

        elif lang in ("javascript", "typescript"):
            with _tf.NamedTemporaryFile(
                suffix=".js", delete=False, mode="w"
            ) as f:
                f.write(code); fname = f.name
            r = _sp.run(
                ["node", "--check", fname],
                capture_output=True, timeout=10
            )
            _os.unlink(fname)
            return r.returncode == 0

        elif lang == "php":
            with _tf.NamedTemporaryFile(
                suffix=".php", delete=False, mode="w"
            ) as f:
                f.write("<?php\n" + code); fname = f.name
            r = _sp.run(
                ["php", "-l", fname],
                capture_output=True, timeout=10
            )
            _os.unlink(fname)
            return r.returncode == 0

        elif lang in ("c/c++", "c", "cpp"):
            ext = ".c"
            with _tf.NamedTemporaryFile(
                suffix=ext, delete=False, mode="w"
            ) as f:
                f.write(code); fname = f.name
            r = _sp.run(
                ["gcc", "-fsyntax-only", fname],
                capture_output=True, timeout=10
            )
            _os.unlink(fname)
            return r.returncode == 0

        elif lang == "ruby":
            with _tf.NamedTemporaryFile(
                suffix=".rb", delete=False, mode="w"
            ) as f:
                f.write(code); fname = f.name
            r = _sp.run(
                ["ruby", "-c", fname],
                capture_output=True, timeout=10
            )
            _os.unlink(fname)
            return r.returncode == 0

        return None

    except (FileNotFoundError, _sp.TimeoutExpired, Exception):
        return None


# ---------------------------------------------------------------------------
# Evaluering  (erstatter den eksisterende evaluate_model)
# ---------------------------------------------------------------------------

def evaluate_model(model_dir: str, db_path: str, max_samples: int = 200):
    
    import ast
    import sacrebleu as _sacrebleu
    from collections import defaultdict
    from pathlib import Path

    torch = _import_torch()
    AutoTokenizer, AutoModelForSeq2SeqLM, *_ = _import_transformers()

    device = "cuda" if torch.cuda.is_available() else "cpu"

    model_path = _fix_codet5_tokenizer_config()
    tokenizer  = AutoTokenizer.from_pretrained(model_path, use_fast=False)
    model      = AutoModelForSeq2SeqLM.from_pretrained(
        model_dir, tie_word_embeddings=False,
    ).to(device)
    model.eval()

    # -----------------------------------------------------------------------
    # Last testdata
    # -----------------------------------------------------------------------
    EXT_TO_LANG = {
        ".py":  "Python",     ".js":  "JavaScript", ".ts": "JavaScript",
        ".php": "PHP",        ".c":   "C/C++",       ".cpp": "C/C++",
        ".h":   "C/C++",      ".java":"Java",        ".go":  "Go",
        ".rb":  "Ruby",       ".rs":  "Rust",
    }

    import sqlite3, random
    conn = sqlite3.connect(db_path)
    cur  = conn.cursor()
    cur.execute("""
        SELECT vuln_function, patch_function, file_path
        FROM functions
        WHERE vuln_function IS NOT NULL AND patch_function IS NOT NULL
    """)
    raw  = cur.fetchall()
    conn.close()

    records = [
        (r[0], r[1], r[2])
        for r in raw if is_clean_pair(r[0], r[1])
    ]

    random.seed(42)
    indices  = list(range(len(records)))
    random.shuffle(indices)
    test_size    = int(len(indices) * 0.1)
    test_records = [records[i] for i in indices[:test_size]]

    n = min(len(test_records), max_samples)

    # -----------------------------------------------------------------------
    # Syntaksvalidering (heuristikk — brukt som fallback)
    # -----------------------------------------------------------------------
    def check_syntax_heuristic(code: str, lang: str) -> bool:
        if lang == "Python":
            try:
                ast.parse(code)
                return True
            except SyntaxError:
                return False
        stripped = code.strip()
        return len(stripped) > 0 and (
            "{" in stripped or "def " in stripped
            or "function" in stripped or "func " in stripped
            or "->" in stripped
        )

    # -----------------------------------------------------------------------
    # Evalueringsloop
    # -----------------------------------------------------------------------
    all_preds:  list[str] = []
    all_refs:   list[str] = []
    exact             = 0
    syntax_valid_pred = 0
    syntax_valid_ref  = 0

    # Kompilerbarhet — teller kun for språk der check_compilability != None
    compile_pred_ok   = 0
    compile_ref_ok    = 0
    compile_total     = 0   # antall eksempler med støttet språk

    lang_stats = defaultdict(lambda: {
        "n": 0, "exact": 0,
        "preds": [], "refs": [],
        "compile_pred_ok": 0, "compile_ref_ok": 0, "compile_total": 0,
    })

    print(f"Evaluating on {n} test examples …")
    for i in range(n):
        vuln, ref, file_path = test_records[i]
        ext  = Path(file_path).suffix.lower() if file_path else ""
        lang = EXT_TO_LANG.get(ext, "Other")

        # Generer patch
        input_text = TASK_PREFIX + vuln
        inputs = tokenizer(
            input_text, return_tensors="pt",
            max_length=MAX_SOURCE_LEN, truncation=True, padding="max_length",
        ).to(device)

        with torch.no_grad():
            out = model.generate(
                **inputs, max_length=MAX_TARGET_LEN,
                num_beams=5, early_stopping=True,
            )
        pred = tokenizer.decode(out[0], skip_special_tokens=True)

        all_preds.append(pred)
        all_refs.append(ref)

        # Exact match
        is_exact = " ".join(pred.split()) == " ".join(ref.split())
        if is_exact:
            exact += 1

        # Syntaksvalidering (heuristikk)
        if check_syntax_heuristic(pred, lang):
            syntax_valid_pred += 1
        if check_syntax_heuristic(ref, lang):
            syntax_valid_ref += 1

        # Kompilerbarhet (språknativ)
        lang_key = lang.lower().replace("/", "").replace("c++","cpp") \
                       .replace("cc","c").strip()
        comp_pred = check_compilability(pred, lang_key)
        comp_ref  = check_compilability(ref,  lang_key)

        if comp_pred is not None:          # Støttet språk
            compile_total += 1
            if comp_pred:
                compile_pred_ok += 1
            if comp_ref:
                compile_ref_ok += 1
            lang_stats[lang]["compile_total"] += 1
            if comp_pred:
                lang_stats[lang]["compile_pred_ok"] += 1
            if comp_ref:
                lang_stats[lang]["compile_ref_ok"] += 1

        # Per-språk stats
        lang_stats[lang]["n"] += 1
        lang_stats[lang]["preds"].append(pred)
        lang_stats[lang]["refs"].append(ref)
        if is_exact:
            lang_stats[lang]["exact"] += 1

        if i < 3:
            print(f"\n[Example {i+1}] [{lang}]")
            print(f"  VULN:     {input_text[:100]}…")
            print(f"  TRUE:     {ref[:100]}…")
            print(f"  PRED:     {pred[:100]}…")
            print(f"  Exact: {is_exact}  |  "
                  f"Syntax: {check_syntax_heuristic(pred, lang)}  |  "
                  f"Compilable: {comp_pred}")

    # -----------------------------------------------------------------------
    # Resultater
    # -----------------------------------------------------------------------
    corpus_bleu = _sacrebleu.corpus_bleu(all_preds, [all_refs])

    print(f"\n{'='*55}")
    print(f"  Exact match:        {exact}/{n} ({100*exact/n:.1f} %)")
    print(f"  Corpus BLEU:        {corpus_bleu.score:.2f}")
    print(f"  Syntax valid pred:  {syntax_valid_pred}/{n} "
          f"({100*syntax_valid_pred/n:.1f} %)")
    print(f"  Syntax valid ref:   {syntax_valid_ref}/{n} "
          f"({100*syntax_valid_ref/n:.1f} %)")

    if compile_total > 0:
        print(f"  Compilable pred:    {compile_pred_ok}/{compile_total} "
              f"({100*compile_pred_ok/compile_total:.1f} %)  "
              f"[{compile_total} supported-lang samples]")
        print(f"  Compilable ref:     {compile_ref_ok}/{compile_total} "
              f"({100*compile_ref_ok/compile_total:.1f} %)")
    print(f"{'='*55}")

    # Per-språk
    print(f"\n{'Per-språk breakdown':=^65}")
    print(f"{'Språk':<15} {'N':>5} {'Exact%':>8} "
          f"{'BLEU':>7} {'Comp%':>7} {'RefComp%':>9}")
    print("-" * 65)

    for lang in sorted(lang_stats, key=lambda x: -lang_stats[x]["n"]):
        s = lang_stats[lang]
        if s["n"] == 0:
            continue
        lang_bleu  = _sacrebleu.corpus_bleu(s["preds"], [s["refs"]]).score
        exact_pct  = 100 * s["exact"] / s["n"]

        if s["compile_total"] > 0:
            comp_pct     = 100 * s["compile_pred_ok"] / s["compile_total"]
            ref_comp_pct = 100 * s["compile_ref_ok"]  / s["compile_total"]
            comp_str     = f"{comp_pct:>6.1f}%"
            ref_comp_str = f"{ref_comp_pct:>8.1f}%"
        else:
            comp_str     = "    N/A"
            ref_comp_str = "      N/A"

        print(f"{lang:<15} {s['n']:>5} {exact_pct:>7.1f}% "
              f"{lang_bleu:>7.2f} {comp_str} {ref_comp_str}")

    print("=" * 65)