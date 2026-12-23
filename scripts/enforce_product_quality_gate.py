#!/usr/bin/env python3
"""Fail-Closed ARCH-GOV-FIRST-PASS-QUALITY-v2.0 Runner & QUALITY-GATE-RECEIPT/v2 Emitter."""
import argparse
import fnmatch
import hashlib
import json
import re
import resource
import subprocess
import sys
import time
import tomllib
from pathlib import Path

if sys.version_info < (3, 11):  # noqa: UP036
    raise SystemExit("Python >= 3.11 is required.")
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

from quality_gate_oracles import (  # noqa: E402
    check_dune_boundaries,
    check_python_ast,
    check_rust_source,
    check_state_models,
    classify_generated_file,
)

SPRAWL_PATTERNS = ("*utils*", "*helpers*", "misc.*", "*_v2.*", "*_new.*", "*_old.*", "*_tmp.*")
ALLOWED_EMAILS = {"witthayatrader@gmail.com", "witthayamaidee@gmail.com", "noreply@github.com"}
AI_WORDS = {
    "celine", "serena", "serene", "seraphina", "athena", "freya", "grace", "lyra",
    "zaphira", "saphira", "kyra", "atheara", "gemma", "inkling", "subagent",
    "claude", "codex", "codexgpt", "gemini", "antigravity", "chatgpt", "openai",
    "anthropic", "copilot", "cursor", "devin", "aider", "sweep", "bot",
}
# GRAMMAR-SPEC-TABLE: RFC-822 Git Trailer & git-log -z NUL-delimited Commit Record Grammar
ASSERT_RE = re.compile(
    r"(?:\bassert(?:_eq|_ne|_matches|!)?\b|prop_assert(?:_eq|_ne)?!|pytest\.raises|#\[should_panic)"
)
WORD_RE = re.compile(r"[a-z0-9]+")
COAUTHOR_RE = re.compile(r"(?im)^\s*(?:co-authored-by|signed-off-by)\s*:\s*(.+)$")
ANGLE_EMAIL_RE = re.compile(r"<([^>]+)>")
AGENT_TRAILER_RE = re.compile(r"(?m)^Agent\s*:")
TASK_TRAILER_RE = re.compile(r"(?m)^Task-ID\s*:\s*[A-Z0-9_-]+")
MONEY_KEYS = ("quant", "price", "order", "pnl", "ledger", "mmas", "exec")
DEFAULT_DUNE = {
    "domain": ["ui", "renderer", "cli", "order_wire", "flatten", "tests"],
    "core": ["ui", "renderer", "frontend", "tests"],
    "strategy": ["order_wire", "flatten", "ui", "renderer", "tests"],
}


def check_agent_triad(root: Path, max_lines: int) -> list[str]:
    triad = [root / n for n in ("AGENTS.md", "CLAUDE.md", "GEMINI.md")]
    if not all(p.is_file() for p in triad):
        return ["missing_agent_triad:require_AGENTS.md_CLAUDE.md_GEMINI.md"]
    raw = triad[0].read_bytes()
    errs = ["contract_drift:AGENTS_CLAUDE_GEMINI_not_identical"] if (triad[1].read_bytes() != raw or triad[2].read_bytes() != raw) else []
    loc = sum(1 for ln in raw.decode("utf-8", "ignore").splitlines() if ln.strip())
    if loc > max_lines:
        errs.append(f"AGENTS.md:prose_bloat_{loc}_gt_{max_lines}:encode_rules_into_lints")
    return errs


def _check_single_commit(rec: str) -> list[str]:
    sha, an, ae, cn, ce, body = rec.lstrip("\n").split("\n", 5)
    errs = []
    for role, name, email in (("author", an, ae), ("committer", cn, ce)):
        if email.strip().lower() not in ALLOWED_EMAILS:
            errs.append(f"commit:{sha[:12]}:unauthorized_{role}_email:{email}")
        if set(WORD_RE.findall(name.lower())) & AI_WORDS:
            errs.append(f"commit:{sha[:12]}:prohibited_ai_{role}_name:{name}")
    for m in COAUTHOR_RE.finditer(body):
        val = m.group(1).strip()
        m_em = ANGLE_EMAIL_RE.search(val)
        em = m_em.group(1).lower() if m_em else ""
        if em not in ALLOWED_EMAILS or (set(WORD_RE.findall(val.lower())) & AI_WORDS):
            errs.append(f"commit:{sha[:12]}:prohibited_ai_or_external_trailer:{val}")
    if AGENT_TRAILER_RE.search(body) and not TASK_TRAILER_RE.search(body):
        errs.append(f"commit:{sha[:12]}:missing_Task-ID_trailer_on_agent_commit")
    return errs


def check_commit_provenance(root: Path, rev_spec: str) -> list[str]:
    out = subprocess.check_output(["git", "-C", str(root), "log", "-z", "--format=%H%n%an%n%ae%n%cn%n%ce%n%B", rev_spec], text=True)
    return [e for rec in out.split("\x00") if rec.strip() for e in _check_single_commit(rec)]


def _resolve_perf_cmd(root: Path, cmd: list[str]) -> list[str]:
    return [str(root / a) if i > 0 and (root / a).is_file() else a for i, a in enumerate(cmd)]


def check_feature_map_and_perf(root: Path, run_runtime: bool) -> list[str]:
    fmd = root / "FEATURE_MAP.md"
    shards = sorted((root / "crates").rglob("DOMAIN_MAP.md")) if (root / "crates").is_dir() else []
    maps = ([fmd] if fmd.is_file() else []) + shards
    if not maps:
        return ["missing_feature_map:FEATURE_MAP.md_or_DOMAIN_MAP.md_required"]
    req = ("## Features", "## Verification Commands", "## Invariants")
    errs = [f"{m.relative_to(root).as_posix()}:missing_section:{s}" for m in maps for s in req if s not in m.read_text("utf-8")]
    pbase = root / "governance" / "PERF_BASELINE.json"
    if pbase.is_file() and run_runtime:
        spec = json.loads(pbase.read_text("utf-8"))
        t0 = time.monotonic()
        proc = subprocess.run(_resolve_perf_cmd(root, spec["command"]), cwd=str(root), capture_output=True, text=True)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        rss_kb = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
        rss_mb = rss_kb / (1024.0 * 1024.0 if sys.platform == "darwin" else 1024.0)
        if proc.returncode != 0:
            errs.append(f"verify_runtime_failed:exit_{proc.returncode}")
        if elapsed_ms > float(spec.get("max_elapsed_ms", 5000.0)):
            errs.append(f"perf_latency_ratchet_exceeded:{elapsed_ms:.1f}ms")
        if rss_mb > float(spec.get("max_peak_rss_mb", 512.0)):
            errs.append(f"perf_rss_ratchet_exceeded:{rss_mb:.1f}MB")
    return errs


def check_attack_the_premise(round_num: int, premise_file: str | None) -> list[str]:
    if round_num < 2:
        return []
    if not premise_file or not Path(premise_file).is_file():
        return [f"round_{round_num}_requires_premise_file:--premise-file_missing"]
    data = json.loads(Path(premise_file).read_text("utf-8"))
    errs = [f"premise_file:missing_{k}" for k in ("failed_premise", "premise_falsification_test", "blast_radius_proof_level") if not data.get(k)]
    if data.get("blast_radius_proof_level") not in ("LEVEL_4_EXECUTED_SCRIPT", "LEVEL_5_RUNNING_APP"):
        errs.append("premise_file:require_LEVEL_4_EXECUTED_SCRIPT_or_LEVEL_5_RUNNING_APP")
    return errs


def _base_file_loc(root: Path, base_ref: str | None, rel: str) -> int | None:
    if not base_ref:
        return None
    proc = subprocess.run(["git", "-C", str(root), "show", f"{base_ref}:{rel}"], capture_output=True, text=True)
    return sum(1 for ln in proc.stdout.splitlines() if ln.strip()) if proc.returncode == 0 else None


def count_new_diff_assertions(root: Path, base_ref: str, head_ref: str, rel: str) -> int:
    diff = subprocess.check_output(["git", "-C", str(root), "diff", "-U0", base_ref, head_ref, "--", rel], text=True)
    added = [ln[1:].strip() for ln in diff.splitlines() if ln.startswith("+") and not ln.startswith("+++")]
    return sum(len(ASSERT_RE.findall(ln)) for ln in added if not ln.startswith(("#", "//")))


def _is_test(rel: str, name: str) -> bool:
    return "tests/" in f"/{rel}" or name.startswith("test_") or name.endswith("_test.rs")


def _load_cfg(root: Path) -> dict:
    cp = root / "governance" / "PRODUCT_CONSTITUTION.toml"
    raw = tomllib.loads(cp.read_text("utf-8")) if cp.is_file() else {}
    nfr, sec = raw.get("nfr_gates", {}), raw.get("security_capabilities", {})
    return {
        "has_const": cp.is_file(),
        "max_contract": int(nfr.get("max_agent_contract_lines", 90)),
        "max_new_cc": int(nfr.get("max_new_fn_cc", 12)),
        "max_slice": int(nfr.get("max_pr_prod_added_loc", 1200)),
        "min_vecs": int(nfr.get("min_redteam_vectors", 5)),
        "decimal_money": bool(nfr.get("enforce_decimal_money", False)),
        "unsafe_paths": list(sec.get("allow_unsafe_paths", [])),
        "hot_paths": list(nfr.get("zero_alloc_hot_paths", ["hot_path/", "03_execution_wire/"])),
        "waiver": raw.get("waivers", {}).get("active_adr", ""),
        "banned": raw.get("denylist", {}).get("banned_tokens", []),
        "boundaries": {**DEFAULT_DUNE, **raw.get("architecture_boundaries", {})},
        "dag_edges": raw.get("architecture_dag", {}).get("forbidden_edges", []),
        "new_caps": {".py": int(nfr.get("new_py_headroom_loc", 420)), ".rs": int(nfr.get("new_rs_headroom_loc", 300)), ".ts": 420, ".tsx": 420, ".go": 420},
        "hard_caps": {".py": int(nfr.get("max_py_loc", 600)), ".rs": int(nfr.get("max_rs_loc", 400)), ".ts": 600, ".tsx": 600, ".go": 600},
    }


def _check_loc_and_gardening(root: Path, rel: str, ext: str, txt: str, cfg: dict, base_ref: str | None, is_new: bool) -> list[str]:
    if cfg["waiver"]:
        return []
    loc = sum(1 for ln in txt.splitlines() if ln.strip())
    if is_new and Path(rel).name in ("mod.rs", "__init__.py") and loc > 80:
        return [f"{rel}:facade_module_bloat_{loc}_gt_80"]
    if is_new:
        return [f"{rel}:new_module_headroom_{loc}_gt_{cfg['new_caps'][ext]}"] if loc > cfg["new_caps"][ext] else []
    hard, base_loc = cfg["hard_caps"][ext], _base_file_loc(root, base_ref, rel)
    if base_loc is not None and base_loc > hard:
        return [f"{rel}:legacy_monolith_grew_{loc}_gt_base_{base_loc}"] if loc > base_loc else []
    return [f"{rel}:hard_loc_{loc}_gt_{hard}"] if loc > hard else []


def _audit_code_file(rel: str, ext: str, txt: str, cfg: dict, is_new: bool, is_test: bool) -> list[str]:
    cc_cap = cfg["max_new_cc"] if is_new else 15
    if ext == ".py":
        return check_python_ast(rel, txt, cc_cap, is_test)
    if ext == ".rs":
        unsafe_ok = any(rel.startswith(p) or p in f"/{rel}" for p in cfg["unsafe_paths"] if p)
        hot_ok = any(rel.startswith(p) or p in f"/{rel}" for p in cfg["hot_paths"] if p)
        money_ok = cfg["decimal_money"] and any(k in rel.lower() for k in MONEY_KEYS)
        return check_rust_source(rel, txt, cc_cap, is_test, money_ok, unsafe_ok, hot_ok)
    return []


def _audit_file(p: Path, root: Path, cfg: dict, base_ref: str | None, is_new: bool) -> list[str]:
    rel, ext = p.relative_to(root).as_posix(), p.suffix.lower()
    errs = [f"{rel}:banned_sprawl_filename" for pat in SPRAWL_PATTERNS if fnmatch.fnmatch(p.name.lower(), pat)]
    if ext not in {".rs", ".py", ".ts", ".tsx", ".go", ".toml", ".md"}:
        return errs
    txt, is_test = p.read_text("utf-8", errors="ignore"), _is_test(rel, p.name)
    if p.name not in ("enforce_product_quality_gate.py", "quality_gate_oracles.py"):
        errs.extend(f"{rel}:banned_token:{t}" for t in cfg["banned"] if t in txt)
    if not is_test:
        errs.extend(check_dune_boundaries(rel, txt, cfg["boundaries"], cfg["dag_edges"]))
    if ext in cfg["hard_caps"]:
        is_gen, gen_errs = classify_generated_file(rel, txt)
        if is_gen:
            return [*errs, *gen_errs]
        if not is_test:
            errs.extend(_check_loc_and_gardening(root, rel, ext, txt, cfg, base_ref, is_new))
        errs.extend(_audit_code_file(rel, ext, txt, cfg, is_new, is_test))
    return errs


def _git_diff_maps(root: Path, base_ref: str | None, head_ref: str) -> tuple[dict[str, str], dict[str, int]]:
    if not base_ref:
        return {}, {}
    ns = subprocess.check_output(["git", "-C", str(root), "diff", "--name-status", "--no-renames", base_ref, head_ref], text=True)
    st = {r.strip(): s.strip()[0] for ln in ns.splitlines() if ln.strip() for s, r in [ln.split("\t", 1)]}
    num = subprocess.check_output(["git", "-C", str(root), "diff", "--numstat", "--no-renames", base_ref, head_ref], text=True)
    ad = {r.strip(): int(a) for ln in num.splitlines() if ln.strip() for a, _d, r in [ln.split("\t", 2)] if a != "-"}
    return st, ad


def _check_diff_totals(root: Path, base_ref: str, head_ref: str, cfg: dict, st: dict[str, str], ad: dict[str, int]) -> list[str]:
    if cfg["waiver"]:
        return []
    p_add, p_touch, vecs = 0, False, 0
    for rel, cnt in ad.items():
        if st.get(rel) == "D" or Path(rel).suffix.lower() not in cfg["hard_caps"]:
            continue
        vecs += count_new_diff_assertions(root, base_ref, head_ref, rel)
        if not _is_test(rel, Path(rel).name):
            p_add, p_touch = p_add + cnt, True
    errs = [f"pr_slice_cap:{p_add}_gt_{cfg['max_slice']}"] if p_add > cfg["max_slice"] else []
    if p_touch and vecs < cfg["min_vecs"]:
        errs.append(f"missing_new_diff_redteam_vectors:{vecs}_lt_{cfg['min_vecs']}")
    return errs


def build_receipt_v2(root: Path, base_ref: str | None, head_ref: str, round_num: int, errs: list[str]) -> dict:
    head_sha = subprocess.check_output(["git", "-C", str(root), "rev-parse", head_ref], text=True).strip()
    core = {
        "schema": "QUALITY-GATE-RECEIPT/v2",
        "policy": "ARCH-GOV-FIRST-PASS-QUALITY-v2.0",
        "mode": "audit-diff" if base_ref else "audit-project",
        "target_id": root.name,
        "base_sha": base_ref or "",
        "target_sha": head_sha,
        "round": round_num,
        "checks_run": ["triad", "dune_boundaries", "ast_headroom_gardening", "state_models_able_to_fail", "feature_map_perf", "5_nfr"],
        "outcome": "PASS" if not errs else "FAIL",
    }
    canon = json.dumps(core, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return {**core, "receipt_sha256": hashlib.sha256(canon).hexdigest(), "violations": errs}


def _target_files(root: Path, base_ref: str | None, diff_only: bool, st: dict[str, str]) -> list[Path]:
    if base_ref and diff_only:
        return [root / rel for rel, code in sorted(st.items()) if code != "D" and (root / rel).is_file()]
    return [p for p in sorted(root.rglob("*")) if p.is_file() and ".git" not in p.parts]


def run_gate(
    root: Path, base_ref: str | None, head_ref: str, round_num: int = 1,
    premise_file: str | None = None, run_runtime: bool = False,
    mermaid_dir: Path | None = None, diff_only: bool = False,
) -> list[str]:
    cfg = _load_cfg(root)
    if not cfg["has_const"]:
        return ["missing_constitution:governance/PRODUCT_CONSTITUTION.toml"]
    errs = check_agent_triad(root, cfg["max_contract"])
    errs.extend(check_state_models(root, mermaid_dir))
    errs.extend(check_feature_map_and_perf(root, run_runtime))
    errs.extend(check_attack_the_premise(round_num, premise_file))
    errs.extend(check_commit_provenance(root, f"{base_ref}..{head_ref}" if base_ref else "-n20"))
    st, ad = _git_diff_maps(root, base_ref, head_ref)
    for p in _target_files(root, base_ref, diff_only, st):
        if p.name != "PRODUCT_CONSTITUTION.toml":
            rel = p.relative_to(root).as_posix()
            errs.extend(_audit_file(p, root, cfg, base_ref, bool(base_ref and st.get(rel) == "A")))
    if base_ref:
        errs.extend(_check_diff_totals(root, base_ref, head_ref, cfg, st, ad))
    return errs


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-root", default=".")
    ap.add_argument("--base-ref")
    ap.add_argument("--head-ref", default="HEAD")
    ap.add_argument("--round", type=int, default=1)
    ap.add_argument("--premise-file")
    ap.add_argument("--diff-only", action="store_true")
    ap.add_argument("--run-runtime", action="store_true")
    ap.add_argument("--out-mermaid-dir")
    ap.add_argument("--out-receipt")
    args = ap.parse_args()
    root = Path(args.repo_root).resolve()
    mdir = Path(args.out_mermaid_dir) if args.out_mermaid_dir else None
    errs = run_gate(root, args.base_ref, args.head_ref, args.round, args.premise_file, args.run_runtime, mdir, args.diff_only)
    rec = build_receipt_v2(root, args.base_ref, args.head_ref, args.round, errs)
    if args.out_receipt:
        Path(args.out_receipt).write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")
    if errs:
        for e in errs:
            print(f"FAIL [{e}]", file=sys.stderr)
        return 1
    print(f"PASS [QUALITY-GATE-RECEIPT/v2 sha256={rec['receipt_sha256'][:16]} target={rec['target_sha'][:12]}]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
