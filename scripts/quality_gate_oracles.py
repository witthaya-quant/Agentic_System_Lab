#!/usr/bin/env python3
"""AST, Rust, Dune-Boundary & BFS Able-to-Fail Statechart Oracles (ARCH-GOV-FIRST-PASS-QUALITY-v2.0)."""
import ast
import fnmatch
import io
import json
import re
import sys
import tokenize
import tomllib
from collections import deque
from pathlib import Path

if sys.version_info < (3, 11):  # noqa: UP036
    raise SystemExit("Python >= 3.11 is required.")
sys.dont_write_bytecode = True

WORKAROUND_RE = re.compile(
    r"\b(?:hack|workaround|temp(?:orary)?\s+(?:fix|hack)|quick\s+fix|band[-\s]?aid|kludge|fixme\b|todo\s*:)",
    re.IGNORECASE,
)
PRESERVED_TAGS = ("INVARIANT:", "COORDINATE-SYSTEM:", "GRAMMAR-SPEC-TABLE:", "SAFETY:", "SCAR-", "ADR-")
RS_FLOAT_RE = re.compile(r"\b(?:f32|f64)\b")
RS_FN_BRANCH_RE = re.compile(r"\b(?:if|else\s+if|for|while|loop|match)\b|&&|\|\||\?")
RS_UNSAFE_RE = re.compile(r"\bunsafe\s*(?:\{|fn\b|impl\b|trait\b)")
GEN_SUFFIXES = (".pb.rs", "_pb2.py", "_pb2_grpc.py", ".gen.rs", ".gen.py", ".gen.ts", ".gen.go")
GEN_SHA_RE = re.compile(r"@generated\b[^\n]*\bsha256:[0-9a-fA-F]{16,64}\b")
HOT_ALLOC_TOKS = (
    "Vec::new(", "Vec::with_capacity(", "Box::new(", "String::new(", "String::from(",
    ".to_string(", ".to_owned(", "format!(", "Mutex::new(", ".lock(",
)


def classify_generated_file(rel: str, text: str) -> tuple[bool, list[str]]:
    if f"/{rel}".find("/generated/") == -1 and not rel.endswith(GEN_SUFFIXES):
        return False, []
    if GEN_SHA_RE.search("\n".join(text.splitlines()[:25])):
        return True, []
    return True, [f"{rel}:1:unverified_generated_file_missing_schema_sha256"]


def _bfs_violates_invariant(initial: dict, transitions: list[dict], invariants: list[dict]) -> bool:
    seen = {json.dumps(initial, sort_keys=True)}
    q = deque([dict(initial)])
    while q:
        st = q.popleft()
        for inv in invariants:
            if all(st.get(k) == v for k, v in inv.get("when", {}).items()) and not all(st.get(k) == v for k, v in inv.get("must", {}).items()):
                return True
        for tr in transitions:
            if all(st.get(k) == v for k, v in tr.get("guard", {}).items()):
                nxt = {**st, **tr.get("assign", {})}
                key = json.dumps(nxt, sort_keys=True)
                if key not in seen:
                    seen.add(key)
                    q.append(nxt)
    return False


def render_mermaid_statechart(spec: dict) -> str:
    init_p = spec.get("initial", {}).get("phase", "INIT")
    lines = ["stateDiagram-v2", f"    [*] --> {init_p}"]
    for tr in spec.get("transitions", []):
        src = tr.get("guard", {}).get("phase", "*")
        lines.append(f"    {src} --> {tr.get('assign', {}).get('phase', src)} : {tr.get('action', 'step')}")
    lines.extend(f"    {term} --> [*]" for term in spec.get("terminal_phases", []))
    return "\n".join(lines) + "\n"


def check_state_models(root: Path, out_mermaid_dir: Path | None = None) -> list[str]:
    sdir = root / "governance" / "STATE_MODELS"
    if not sdir.is_dir():
        return ["missing_state_models_dir:governance/STATE_MODELS"]
    models = sorted(sdir.glob("*.json"))
    if not models:
        return ["governance/STATE_MODELS:at_least_one_state_model_required"]
    errs = []
    for mp in models:
        spec = json.loads(mp.read_text("utf-8"))
        init, trs, invs = spec.get("initial", {}), spec.get("transitions", []), spec.get("invariants", [])
        if _bfs_violates_invariant(init, trs, invs):
            errs.append(f"{mp.name}:base_state_model_violates_invariant")
        muts = spec.get("able_to_fail_mutations") or []
        if not muts:
            errs.append(f"{mp.name}:missing_able_to_fail_mutations")
        for mut in muts:
            if not _bfs_violates_invariant(init, trs + (mut.get("inject_transitions") or []), invs):
                errs.append(f"{mp.name}:mutation_did_not_fail_closed:{mut.get('name', 'unnamed')}")
        if out_mermaid_dir:
            out_mermaid_dir.mkdir(parents=True, exist_ok=True)
            (out_mermaid_dir / f"{mp.stem}.mmd").write_text(render_mermaid_statechart(spec), encoding="utf-8")
    return errs


def _is_allowed_py_noqa(ln: int, raw: str, tag: str, has_ver: bool) -> bool:
    return ln <= 40 and (("sys.version_info" in raw and tag == "#noqa:up036") or (has_ver and tag == "#noqa:e402"))


def _check_py_tokens(rel: str, text: str, is_test: bool) -> list[str]:
    lines = text.splitlines()
    has_ver = "sys.version_info" in "\n".join(lines[:25])
    errs = []
    for tok in tokenize.generate_tokens(io.StringIO(text).readline):
        if tok.type != tokenize.COMMENT:
            continue
        ln, low = tok.start[0], tok.string.lower()
        raw = lines[ln - 1] if ln <= len(lines) else ""
        if ("noqa" in low or "type: ignore" in low) and not _is_allowed_py_noqa(ln, raw, low.strip().replace(" ", ""), has_ver):
            errs.append(f"{rel}:{ln}:unauthorized_lint_suppression:FIX_resolve_root_cause")
        if not is_test and not any(t in tok.string for t in PRESERVED_TAGS) and WORKAROUND_RE.search(tok.string):
            errs.append(f"{rel}:{ln}:workaround_comment_contagion:WHY_excuses_spread_slop_FIX_encode_in_types")
    return errs


def _py_cc(node: ast.AST) -> int:
    br = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.IfExp, ast.ExceptHandler, ast.comprehension, ast.Match)
    return 1 + sum(1 for n in ast.walk(node) if isinstance(n, br)) + sum(max(0, len(n.values) - 1) for n in ast.walk(node) if isinstance(n, ast.BoolOp))


def check_python_ast(rel: str, text: str, cc_cap: int, is_test: bool) -> list[str]:
    try:
        errs = _check_py_tokens(rel, text, is_test)
        tree = ast.parse(text, filename=rel)
    except (SyntaxError, tokenize.TokenError) as exc:
        return [f"{rel}:1:python_parse_error:{exc}"]
    for n in ast.walk(tree):
        if not is_test and isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and _py_cc(n) > cc_cap:
            errs.append(f"{rel}:{n.lineno}:cc_{_py_cc(n)}_gt_{cc_cap}:{n.name}:FIX_extract_pure_helper")
        elif isinstance(n, ast.Call) and any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in n.keywords):
            errs.append(f"{rel}:{n.lineno}:security_shell_true_banned:FIX_pass_argv_list")
    return errs


def _find_cfg_end(clean: str, pos: int) -> int:
    i, n, depth = pos, len(clean), 0
    while i < n:
        c = clean[i]
        if c == "{" and depth == 0:
            b_depth, j = 1, i + 1
            while j < n and b_depth > 0:
                b_depth += (clean[j] == "{") - (clean[j] == "}")
                j += 1
            return j
        if c in "([":
            depth += 1
        elif c in "})]":
            if depth == 0:
                return i
            depth -= 1
        elif depth == 0 and c in ";,":
            return i + 1
        i += 1
    return n


def mask_rust_cfg_test(text: str) -> str:
    buf = list(text)
    for m in re.finditer(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]", text):
        for k in range(m.start(), _find_cfg_end(text, m.end())):
            if buf[k] != "\n":
                buf[k] = " "
    return "".join(buf)


def _check_rs_comment(rel: str, idx: int, ln: str) -> tuple[str, list[str]]:
    if "//" not in ln:
        return ln, []
    code_part, cmt = ln.split("//", 1)
    if not cmt.startswith(("/", "!")) and not any(t in cmt for t in PRESERVED_TAGS) and WORKAROUND_RE.search(cmt):
        return code_part, [f"{rel}:{idx}:workaround_comment_contagion:FIX_encode_invariant_in_rust_type"]
    return code_part, []


def _check_rs_unsafe_hot(
    rel: str, idx: int, code_part: str, prev_win: str, unsafe_ok: bool, hot_ok: bool
) -> list[str]:
    errs: list[str] = []
    if RS_UNSAFE_RE.search(code_part) and not (unsafe_ok and "SAFETY:" in prev_win):
        errs.append(f"{rel}:{idx}:unauthorized_rust_unsafe_or_missing_safety_doc")
    if hot_ok and "COLD-INIT:" not in prev_win and any(t in code_part for t in HOT_ALLOC_TOKS):
        errs.append(f"{rel}:{idx}:hot_path_heap_alloc_or_lock_banned")
    return errs


def _check_rs_line(
    rel: str, idx: int, ln: str, prev_win: str, decimal_money: bool, unsafe_ok: bool, hot_ok: bool
) -> list[str]:
    code_part, errs = _check_rs_comment(rel, idx, ln)
    compact = code_part.replace(" ", "")
    if "#[allow(" in compact:
        errs.append(f"{rel}:{idx}:unauthorized_rust_allow_attr")
    if any(t in code_part for t in (".unwrap(", "todo!(", "unimplemented!(")):
        errs.append(f"{rel}:{idx}:banned_prod_panic_primitive:FIX_return_Result")
    if any(t in compact for t in ('Command::new("sh")', 'Command::new("bash")', '.arg("-c")')):
        errs.append(f"{rel}:{idx}:security_shell_c_spawn_banned")
    if "unbounded_channel" in code_part:
        errs.append(f"{rel}:{idx}:unbounded_channel_banned:FIX_use_bounded_mpsc")
    if decimal_money and RS_FLOAT_RE.search(code_part):
        errs.append(f"{rel}:{idx}:float_in_quant_money_path_banned:FIX_use_PriceDecimal")
    errs.extend(_check_rs_unsafe_hot(rel, idx, code_part, prev_win, unsafe_ok, hot_ok))
    return errs


def check_rust_source(
    rel: str, text: str, cc_cap: int, is_test: bool, decimal_money: bool,
    unsafe_ok: bool = False, hot_ok: bool = False,
) -> list[str]:
    if is_test:
        return []
    prod = mask_rust_cfg_test(text)
    raw_lns = text.splitlines()
    errs = [
        e for idx, ln in enumerate(prod.splitlines(), 1)
        for e in _check_rs_line(
            rel, idx, ln, "\n".join(raw_lns[max(0, idx - 4) : idx]), decimal_money, unsafe_ok, hot_ok
        )
    ]
    for m in re.finditer(r"\bfn\s+([A-Za-z0-9_]+)[^{;]*\{", prod):
        j, n, depth = m.end(), len(prod), 1
        while j < n and depth > 0:
            depth += (prod[j] == "{") - (prod[j] == "}")
            j += 1
        cc = 1 + len(RS_FN_BRANCH_RE.findall(prod[m.end() : max(m.end(), j - 1)]))
        if cc > cc_cap:
            errs.append(f"{rel}:{prod.count(chr(10), 0, m.start()) + 1}:rust_cc_{cc}_gt_{cc_cap}:{m.group(1)}")
    return errs


def _check_cargo_toml_dag(rel: str, txt: str, dag_edges: list[list[str]]) -> list[str]:
    if not (rel.endswith("Cargo.toml") and Path(rel).parts[0] == "crates"):
        return []
    data = tomllib.loads(txt)
    pkg = data.get("package", {}).get("name", Path(rel).parent.name)
    deps = set((data.get("dependencies") or {}).keys()) | set((data.get("dev-dependencies") or {}).keys())
    return [
        f"{rel}:forbidden_cargo_dag:{pkg}->{d}"
        for src_p, dst_p in dag_edges
        if fnmatch.fnmatch(pkg, src_p)
        for d in sorted(deps)
        if fnmatch.fnmatch(d, dst_p)
    ]


def check_dune_boundaries(rel: str, txt: str, boundaries: dict[str, list[str]], dag_edges: list[list[str]]) -> list[str]:
    parts_low = {s.lower() for s in Path(rel).parts[:-1]}
    errs = [
        f"{rel}:1:dune_boundary_{layer}_imports_{bad}:FIX_depend_on_port_trait"
        for layer, bad_list in boundaries.items()
        if layer.lower() in parts_low
        for bad in bad_list
        if re.search(rf"(?:^|\n)\s*(?:import|from|use)\s+[\w.:]*\b{re.escape(bad)}\b", txt)
    ]
    return errs + _check_cargo_toml_dag(rel, txt, dag_edges)
