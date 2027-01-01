#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
unset PYTHONOPTIMIZE

# Discovery imports browser tests too. Use one interpreter for the entire gate.
python=
for candidate in .venv/bin/python3 .evo-venv/bin/python3 python3 /data/evo-os/tools-venv/bin/python3; do
  if "$candidate" -c 'import playwright.sync_api' >/dev/null 2>&1; then
    python=$candidate
    break
  fi
done
if [[ -z "$python" ]]; then
  echo "ERROR: Install Python Playwright and Chromium or Google Chrome (see README)." >&2
  exit 1
fi
echo "Verification interpreter: $python"

# Prefer the checkout over any globally installed copy. A warm build is incremental.
export CARGO_TARGET_DIR="$PWD/rust_engine/target"
if command -v cargo >/dev/null 2>&1; then
  cargo build --release --manifest-path rust_engine/Cargo.toml --locked
  export SOLGUARD_AST_BIN="$CARGO_TARGET_DIR/release/solguard-ast"
  test -x "$SOLGUARD_AST_BIN"
elif ! "$python" -c 'from rust_engine_bridge import find_rust_engine_bin; raise SystemExit(find_rust_engine_bin() is None)'; then
  echo "ERROR: Install Rust with Cargo to build solguard-ast or supply a compiled SOLGUARD_AST_BIN." >&2
  exit 1
fi

"$python" -m py_compile \
  auditor.py rpc_inspector.py server.py rust_ast.py solguard_cli.py \
  github_auditor.py patch_suggester.py gpu_triage.py pr_comment_bot.py rust_engine_bridge.py \
  test_solguard.py test_solguard_cli.py test_solguard_rpc.py test_server_e2e.py \
  test_dx_tooling.py test_gpu_triage.py test_rust_engine.py test_benchmark.py \
  benchmark/run_benchmark.py test_ui_playwright.py

"$python" -m unittest discover -s . -p 'test_solguard*.py' -v
"$python" -m unittest discover -s tests -p 'test_*.py' -v
"$python" -m unittest test_server_e2e.py test_dx_tooling.py test_gpu_triage.py test_rust_engine.py -v
"$python" -m unittest benchmark/external/test_external_benchmark.py -v

if [[ -d benchmark_sandbox/real_corpus ]]; then
  "$python" solguard_cli.py scan benchmark_sandbox/real_corpus --format json | "$python" -c '
import json, sys
data = json.load(sys.stdin)
findings = data.get("findings", [])
total = data.get("total_findings", -1)
assert total == len(findings), f"total_findings mismatch: {total} != {len(findings)}"
assert total <= 8, f"Expected <= 8 findings on benchmark_sandbox/real_corpus, got {total}: {findings}"
set_auth_hits = {
    (f.get("rule_id"), f.get("line"))
    for f in findings
    if str(f.get("file", "")).endswith("set_authority.rs")
}
assert ("SOL-008", 87) in set_auth_hits and ("SOL-008", 89) in set_auth_hits, (
    f"Expected genuine SOL-008 advisories at set_authority.rs:87,89; got {findings}"
)
nfiles = len(data.get("files_scanned", []))
loc = data.get("lines_scanned", 0)
score = data.get("security_score", 0)
print(f"REAL_CORPUS_BENCHMARK_GATE PASS: files={nfiles} loc={loc} total_findings={total} (<= 8) score={score}/100")
for f in findings:
    rid, sev, fn, ln, title = f["rule_id"], f["severity"], f["file"], f["line"], f["title"]
    print(f"  - [{rid}] {sev} {fn}:{ln} :: {title}")
'
elif [[ -e benchmark_sandbox/real_corpus || -L benchmark_sandbox/real_corpus ]]; then
  echo "ERROR: benchmark_sandbox/real_corpus must be a directory." >&2
  exit 1
else
  echo "REAL_CORPUS_BENCHMARK_GATE SKIP: optional private corpus absent"
fi

# This suite also executes the benchmark CLI with an isolated output file.
"$python" -m unittest test_benchmark.py -v

exec "$python" -m unittest test_ui_playwright.py -v
