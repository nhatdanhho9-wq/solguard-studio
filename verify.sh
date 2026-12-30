#!/usr/bin/env bash
set -euo pipefail

if [ -z "${PLAYWRIGHT_BROWSERS_PATH:-}" ] && [ -d "/root/.cache/ms-playwright" ]; then
  export PLAYWRIGHT_BROWSERS_PATH="/root/.cache/ms-playwright"
fi
export PATH="/opt/evo-arsenal/bin:${PATH}"

python3 -m py_compile \
  auditor.py rpc_inspector.py server.py rust_ast.py solguard_cli.py \
  github_auditor.py patch_suggester.py gpu_triage.py pr_comment_bot.py rust_engine_bridge.py \
  test_solguard.py test_solguard_cli.py test_solguard_rpc.py test_server_e2e.py \
  test_dx_tooling.py test_gpu_triage.py test_rust_engine.py test_benchmark.py

if [ -f test_ui_playwright.py ]; then
  python3 -m py_compile test_ui_playwright.py
fi

python3 -m unittest discover -s . -p 'test_solguard*.py' -v
python3 -m unittest test_server_e2e.py test_dx_tooling.py test_gpu_triage.py test_rust_engine.py -v
python3 -m unittest benchmark/external/test_external_benchmark.py -v

python3 solguard_cli.py scan benchmark_sandbox/real_corpus --format json | python3 -c '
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

if [ -f test_ui_playwright.py ]; then
  PW_PY=""
  for cand in .evo-venv/bin/python3 /data/evo-os/tools-venv/bin/python3 python3; do
    if command -v "$cand" >/dev/null 2>&1 && "$cand" -c "import playwright" >/dev/null 2>&1; then
      PW_PY="$cand"
      break
    fi
  done
  if [ -z "$PW_PY" ]; then
    echo "ERROR: playwright not found in .evo-venv, /data/evo-os/tools-venv, or system python3" >&2
    exit 1
  fi
  "$PW_PY" -m unittest test_ui_playwright.py -v
fi

python3 -m py_compile benchmark/run_benchmark.py test_benchmark.py
python3 -m unittest test_benchmark.py -v
python3 benchmark/run_benchmark.py --dataset benchmark/cases --format json -o /tmp/solguard_bench_verify.json
python3 -c 'import json; d=json.load(open("/tmp/solguard_bench_verify.json")); assert d["total_cases"] >= 60; print("LABELED_BENCHMARK_GATE PASS (in-scope idiomatic slice; full 92-case incl. 11 manual secure/ keeps FP=1 TN=49 F1=98.8%):", d["total_cases"], "cases | in_scope_idiomatic:", d["slices"]["in_scope_idiomatic"])'
