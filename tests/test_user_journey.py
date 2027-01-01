#!/usr/bin/env python3
"""End-to-end user journey verification for SolGuard Studio.

Verifies cold-start CLI execution, 92-case benchmark invariants, VSIX bundled
extraction & Quick Fix compilation for SOL-001/SOL-011/SOL-013 against real
Anchor 0.31.1, and GitHub Actions workflow + PR inline suggestion bot flows.
"""
from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from auditor import SAMPLE_SECURE_VAULT, SAMPLE_VULNERABLE_VAULT, audit_anchor_source
from patch_suggester import suggest_patch
from rust_engine_bridge import audit_with_rust_engine, find_rust_engine_bin

VSIX_PATH = ROOT / "vscode-extension" / "solguard-vscode-2.0.0.vsix"
QUICKFIX_FIXTURE = ROOT / "tests" / "quickfix"


SOL001_VULN_SRC = """use anchor_lang::prelude::*;

declare_id!("SoLGuardVu1nVau1t11111111111111111111111111");

#[program]
pub mod signer_fix_demo {
    use super::*;

    pub fn update_fee(ctx: Context<UpdateFee>, fee_bps: u64) -> Result<()> {
        ctx.accounts.config.fee_bps = fee_bps;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct UpdateFee<'info> {
    #[account(mut, has_one = authority)]
    pub config: Account<'info, Config>,
    pub authority: AccountInfo<'info>,
}

#[account]
pub struct Config {
    pub authority: Pubkey,
    pub fee_bps: u64,
}
"""

SOL011_VULN_SRC = """use anchor_lang::prelude::*;

declare_id!("SoLGuardVu1nVau1t11111111111111111111111111");

#[program]
pub mod dup_mut_fix_demo {
    use super::*;

    pub fn transfer_points(ctx: Context<TransferPoints>, delta: u64) -> Result<()> {
        ctx.accounts.user_a.points = ctx.accounts.user_a.points
            .checked_sub(delta)
            .ok_or(anchor_lang::prelude::ProgramError::ArithmeticOverflow)?;
        ctx.accounts.user_b.points = ctx.accounts.user_b.points
            .checked_add(delta)
            .ok_or(anchor_lang::prelude::ProgramError::ArithmeticOverflow)?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct TransferPoints<'info> {
    #[account(mut, has_one = authority)]
    pub user_a: Account<'info, UserAccount>,
    #[account(mut, has_one = authority)]
    pub user_b: Account<'info, UserAccount>,
    pub authority: Signer<'info>,
}

#[account]
pub struct UserAccount {
    pub authority: Pubkey,
    pub points: u64,
}
"""

SOL013_VULN_SRC = """use anchor_lang::prelude::*;

declare_id!("SoLGuardVu1nVau1t11111111111111111111111111");

#[program]
pub mod sysvar_fix_demo {
    use super::*;

    pub fn inspect_rent(ctx: Context<InspectRent>) -> Result<()> {
        msg!("{}", ctx.accounts.rent.key());
        Ok(())
    }
}

#[derive(Accounts)]
pub struct InspectRent<'info> {
    pub rent: AccountInfo<'info>,
}
"""


def _apply_patch_lines(source: str, patch: dict) -> str:
    lines = source.splitlines()
    start_idx = int(patch["start_line"]) - 1
    end_idx = int(patch["end_line"]) - 1
    updated = lines[:start_idx] + list(patch["patched_lines"]) + lines[end_idx + 1 :]
    return "\n".join(updated) + ("\n" if source.endswith("\n") else "")


def _cargo_check_in_crate(source: str, crate_dir: pathlib.Path) -> subprocess.CompletedProcess[str]:
    (crate_dir / "src" / "lib.rs").write_text(source, encoding="utf-8")
    env = dict(
        os.environ,
        CARGO_TARGET_DIR=str(crate_dir / "target"),
        CARGO_TERM_COLOR="never",
    )
    if env.get("SOLGUARD_CARGO_HOME"):
        env["CARGO_HOME"] = env["SOLGUARD_CARGO_HOME"]
    return subprocess.run(
        ["cargo", "check", "--locked"],
        cwd=crate_dir,
        env=env,
        text=True,
        capture_output=True,
        timeout=300,
    )


class TestEndToEndUserJourneys(unittest.TestCase):
    def test_cold_start_cli_rules_scan_sarif_and_92_case_benchmark(self) -> None:
        with tempfile.TemporaryDirectory(prefix="solguard-cli-cold-") as tmp:
            workdir = pathlib.Path(tmp)
            home_dir = workdir / "home"
            home_dir.mkdir()
            env = dict(os.environ, HOME=str(home_dir))

            vuln_file = workdir / "vulnerable_vault.rs"
            vuln_file.write_text(SAMPLE_VULNERABLE_VAULT, encoding="utf-8")
            secure_file = workdir / "secure_vault.rs"
            secure_file.write_text(SAMPLE_SECURE_VAULT, encoding="utf-8")

            # 1. `solguard_cli.py rules` lists all 13 rules cleanly
            rules_proc = subprocess.run(
                [sys.executable, str(ROOT / "solguard_cli.py"), "rules"],
                cwd=workdir,
                env=env,
                text=True,
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(rules_proc.returncode, 0, rules_proc.stdout + rules_proc.stderr)
            for idx in range(1, 14):
                self.assertIn(f"SOL-{idx:03d}", rules_proc.stdout)

            # 2. Cold-start Python scan emits JSON + exits 1 on --fail-on high
            py_json_out = workdir / "py-report.json"
            py_proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "solguard_cli.py"),
                    "scan",
                    str(vuln_file),
                    "--engine",
                    "python",
                    "--format",
                    "json",
                    "--fix-preview",
                    "--fail-on",
                    "high",
                    "-o",
                    str(py_json_out),
                ],
                cwd=workdir,
                env=env,
                text=True,
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(py_proc.returncode, 1, py_proc.stdout + py_proc.stderr)
            py_report = json.loads(py_json_out.read_text(encoding="utf-8"))
            py_rules = {f["rule_id"] for f in py_report["findings"]}
            self.assertTrue({"SOL-001", "SOL-002", "SOL-003", "SOL-004", "SOL-006"}.issubset(py_rules))

            # 3. Cold-start Rust syn 2.0 SARIF scan matches Python rule set
            self.assertIsNotNone(
                find_rust_engine_bin(),
                "Expected compiled solguard-ast binary during verification",
            )
            sarif_out = workdir / "rust-report.sarif"
            rust_proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "solguard_cli.py"),
                    "scan",
                    str(vuln_file),
                    "--engine",
                    "rust-syn",
                    "--format",
                    "sarif",
                    "--fix-preview",
                    "--fail-on",
                    "high",
                    "-o",
                    str(sarif_out),
                ],
                cwd=workdir,
                env=env,
                text=True,
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(rust_proc.returncode, 1, rust_proc.stdout + rust_proc.stderr)
            sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(sarif.get("version"), "2.1.0")
            self.assertEqual(len(sarif.get("runs", [])), 1)
            sarif_rules = {r["ruleId"] for r in sarif["runs"][0]["results"]}
            self.assertEqual(sarif_rules, py_rules)

            # 4. Hardened vault passes with exit code 0 and score 100/100
            sec_proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "solguard_cli.py"),
                    "scan",
                    str(secure_file),
                    "--engine",
                    "auto",
                    "--format",
                    "text",
                    "--fail-on",
                    "high",
                ],
                cwd=workdir,
                env=env,
                text=True,
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(sec_proc.returncode, 0, sec_proc.stdout + sec_proc.stderr)
            self.assertIn("100/100", sec_proc.stdout)

            # 5. Cold-start 92-case benchmark CLI matches exact published F1 invariants
            bench_out = workdir / "benchmark-92.json"
            bench_proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "benchmark" / "run_benchmark.py"),
                    "--dataset",
                    str(ROOT / "benchmark" / "cases"),
                    "--format",
                    "json",
                    "-o",
                    str(bench_out),
                ],
                cwd=workdir,
                env=env,
                text=True,
                capture_output=True,
                timeout=60,
            )
            self.assertEqual(bench_proc.returncode, 0, bench_proc.stdout + bench_proc.stderr)
            bench = json.loads(bench_out.read_text(encoding="utf-8"))
            self.assertEqual(bench["total_cases"], 92)
            self.assertEqual(bench["slices"]["in_scope_idiomatic"]["f1"], 1.0)
            self.assertEqual(bench["slices"]["in_scope_all"]["f1"], 0.9882)
            self.assertEqual(bench["slices"]["full_sealevel_all"]["f1"], 0.963)

    def test_vsix_bundled_quickfix_and_anchor_compile_sol001_sol011_sol013(self) -> None:
        self.assertTrue(VSIX_PATH.is_file(), f"Missing packaged VSIX: {VSIX_PATH}")
        cases = [
            ("SOL-001", "signer_fix.rs", SOL001_VULN_SRC, "Signer<'info>"),
            ("SOL-011", "dup_mut_fix.rs", SOL011_VULN_SRC, "constraint = user_a.key() != user_b.key()"),
            ("SOL-013", "sysvar_fix.rs", SOL013_VULN_SRC, "Sysvar<'info, Rent>"),
        ]

        node_runner = r"""
const fs = require('fs');
const Module = require('module');
const path = require('path');

const extDir = process.argv[1];
const targetFile = process.argv[2];
const ruleId = process.argv[3];
const targetLine = process.argv[4] ? Number(process.argv[4]) : 0;
const allowEmpty = process.argv[5] === 'allow-empty';
const workspaceDir = path.dirname(targetFile);

class Position { constructor(line, character) { this.line = line; this.character = character; } }
class Range {
  constructor(a, b, c, d) {
    if (a instanceof Position && b instanceof Position) { this.start = a; this.end = b; }
    else { this.start = new Position(a, b); this.end = new Position(c, d); }
  }
}
class Uri {
  constructor(fsPath) { this.fsPath = fsPath; this.path = fsPath; this.scheme = 'file'; }
  static file(p) { return new Uri(p); }
}
class WorkspaceEdit {
  constructor() { this.edits = []; }
  replace(uri, range, newText) { this.edits.push({ startLine: range.start.line, endLine: range.end.line, newText }); }
}
class CodeAction { constructor(title, kind) { this.title = title; this.kind = kind; } }
class Diagnostic { constructor(range, message, severity) { this.range = range; this.message = message; this.severity = severity; } }

const vscodeMock = {
  DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2, Hint: 3 },
  CodeActionKind: { QuickFix: { value: 'quickfix' } },
  Position, Range, Uri, WorkspaceEdit, CodeAction, Diagnostic,
};
const origLoad = Module._load;
Module._load = function (req) {
  if (req === 'vscode') return vscodeMock;
  return origLoad.apply(this, arguments);
};

const { resolveSolGuardDir, runSolGuardScan } = require(path.join(extDir, 'out', 'scanner.js'));
const { SolGuardCodeActionProvider } = require(path.join(extDir, 'out', 'codeActions.js'));

(async () => {
  const resolved = resolveSolGuardDir('', extDir, workspaceDir);
  if (resolved !== extDir) {
    throw new Error(`Expected pure VSIX bundle resolution (${extDir}), got ${resolved}`);
  }
  const report = await runSolGuardScan(targetFile, process.env.PYTHON_BIN || 'python3', resolved, 'python');
  const finding = (report.findings || []).find(
    f => f.rule_id === ruleId && (!targetLine || f.line === targetLine)
  );
  if (!finding) {
    throw new Error(`Missing ${ruleId} (line=${targetLine}) in VSIX scan findings: ${JSON.stringify(report.findings)}`);
  }
  const text = fs.readFileSync(targetFile, 'utf-8');
  const lines = text.split(/\r?\n/);
  const doc = {
    uri: Uri.file(targetFile),
    fileName: targetFile,
    lineCount: lines.length,
    lineAt(idx) {
      const t = lines[idx] || '';
      return { lineNumber: idx, text: t, range: new Range(idx, 0, idx, t.length) };
    },
  };
  const line0 = Math.max(0, (finding.line || 1) - 1);
  const diag = new Diagnostic(new Range(line0, 0, line0, 80), finding.title, 0);
  diag.code = finding.rule_id;
  const provider = new SolGuardCodeActionProvider(new Map([[targetFile, report.findings]]));
  const actions = provider.provideCodeActions(doc, new Range(line0, 0, line0, 20), { diagnostics: [diag] });
  const qf = actions.find(a => a.title.includes(`Quick Fix [${ruleId}]`));
  if (allowEmpty) {
    process.stdout.write(JSON.stringify({
      resolved,
      engine: report.engine,
      findingLine: finding.line,
      hasQuickFix: Boolean(qf),
      titles: actions.map(a => a.title),
    }));
    return;
  }
  if (!qf || !qf.edit || qf.edit.edits.length !== 1) {
    throw new Error(`Missing Quick Fix edit for ${ruleId}: ${JSON.stringify(actions.map(a => a.title))}`);
  }
  process.stdout.write(JSON.stringify({
    resolved,
    engine: report.engine,
    findingLine: finding.line,
    isPreferred: Boolean(qf.isPreferred),
    edit: qf.edit.edits[0],
  }));
})().catch(err => { console.error(err); process.exit(1); });
"""

        with tempfile.TemporaryDirectory(prefix="solguard-journey-qf-") as tmp:
            base = pathlib.Path(tmp)
            vsix_extract = base / "vsix"
            with zipfile.ZipFile(VSIX_PATH) as zf:
                zf.extractall(vsix_extract)
            ext_dir = vsix_extract / "extension"

            # Isolated disposable Anchor 0.31.1 crate (zero shared /tmp target cache)
            crate_dir = base / "anchor_crate"
            (crate_dir / "src").mkdir(parents=True)
            for fname in ("Cargo.toml", "Cargo.lock"):
                shutil.copyfile(QUICKFIX_FIXTURE / fname, crate_dir / fname)

            for rule_id, filename, vuln_src, expected_snippet in cases:
                with self.subTest(rule=rule_id):
                    isolated_ws = base / f"ws_{rule_id.lower()}"
                    isolated_ws.mkdir()
                    rs_path = isolated_ws / filename
                    rs_path.write_text(vuln_src, encoding="utf-8")

                    # 1. Verify both Python and Rust engines detect the rule before fix
                    py_before = audit_anchor_source(vuln_src, filename)
                    py_hit = next((f for f in py_before["findings"] if f["rule_id"] == rule_id), None)
                    self.assertIsNotNone(py_hit, f"Python engine missed {rule_id}")

                    rust_before = audit_with_rust_engine(str(rs_path))
                    self.assertIsNotNone(rust_before, "Rust engine unavailable")
                    rust_hit = next((f for f in rust_before["findings"] if f["rule_id"] == rule_id), None)
                    self.assertIsNotNone(rust_hit, f"Rust engine missed {rule_id}")

                    # 2. Run extracted VSIX bundle (no checkout, no cliDir) to obtain real WorkspaceEdit
                    node_proc = subprocess.run(
                        ["node", "-e", node_runner, str(ext_dir), str(rs_path), rule_id],
                        cwd=isolated_ws,
                        env=dict(os.environ, PYTHON_BIN=sys.executable),
                        text=True,
                        capture_output=True,
                        timeout=30,
                    )
                    self.assertEqual(node_proc.returncode, 0, node_proc.stdout + node_proc.stderr)
                    vsix_res = json.loads(node_proc.stdout)
                    edit = vsix_res["edit"]
                    self.assertIn(expected_snippet, edit["newText"])

                    # 3. Verify VSIX WorkspaceEdit matches patch_suggester output
                    py_patch = suggest_patch(vuln_src, py_hit)
                    self.assertEqual(edit["startLine"], py_patch["start_line"] - 1)
                    self.assertEqual(edit["endLine"], py_patch["end_line"] - 1)
                    self.assertEqual(edit["newText"], "\n".join(py_patch["patched_lines"]))

                    # 4. Apply exact Quick Fix edit and confirm both engines report 0 findings for rule_id
                    patched_src = _apply_patch_lines(vuln_src, py_patch)
                    self.assertIn(expected_snippet, patched_src)
                    rs_path.write_text(patched_src, encoding="utf-8")

                    py_after = audit_anchor_source(patched_src, filename)
                    self.assertEqual(
                        [f for f in py_after["findings"] if f["rule_id"] == rule_id],
                        [],
                        f"{rule_id} persisted in Python after Quick Fix:\n{patched_src}",
                    )
                    rust_after = audit_with_rust_engine(str(rs_path))
                    self.assertEqual(
                        [f for f in rust_after["findings"] if f["rule_id"] == rule_id],
                        [],
                        f"{rule_id} persisted in Rust after Quick Fix:\n{patched_src}",
                    )

                    # 5. Compile the Quick-Fixed Anchor program with locked Anchor 0.31.1
                    check = _cargo_check_in_crate(patched_src, crate_dir)
                    self.assertEqual(
                        check.returncode,
                        0,
                        f"Anchor 0.31.1 failed to compile Quick Fix for {rule_id}:\n"
                        + (check.stderr or check.stdout)[-4000:],
                    )

            # 6. Host #B3: packaged VSIX CloseVault.vault (SOL-002 line 48) adds Signer<'info> + compiles standalone
            with self.subTest(rule="SOL-002-CloseVault"):
                ws_close = base / "ws_sol002_close"
                ws_close.mkdir()
                vault_path = ws_close / "vulnerable_vault.rs"
                vault_path.write_text(SAMPLE_VULNERABLE_VAULT, encoding="utf-8")

                node_proc = subprocess.run(
                    ["node", "-e", node_runner, str(ext_dir), str(vault_path), "SOL-002", "48"],
                    cwd=ws_close,
                    env=dict(os.environ, PYTHON_BIN=sys.executable),
                    text=True,
                    capture_output=True,
                    timeout=30,
                )
                self.assertEqual(node_proc.returncode, 0, node_proc.stdout + node_proc.stderr)
                vsix_res = json.loads(node_proc.stdout)
                self.assertFalse(vsix_res["isPreferred"], "Adding an account to CloseVault must not be preferred")
                edit = vsix_res["edit"]
                self.assertIn("pub authority: Signer<'info>,", edit["newText"])
                self.assertIn("#[account(mut, has_one = authority)]", edit["newText"])

                close_hit, = [
                    f
                    for f in audit_anchor_source(SAMPLE_VULNERABLE_VAULT, "vulnerable_vault.rs")["findings"]
                    if f["rule_id"] == "SOL-002" and f["line"] == 48
                ]
                py_patch = suggest_patch(SAMPLE_VULNERABLE_VAULT, close_hit)
                self.assertEqual(edit["startLine"], py_patch["start_line"] - 1)
                self.assertEqual(edit["endLine"], py_patch["end_line"] - 1)
                self.assertEqual(edit["newText"], "\n".join(py_patch["patched_lines"]))

                patched_vault = _apply_patch_lines(SAMPLE_VULNERABLE_VAULT, py_patch)
                vault_path.write_text(patched_vault, encoding="utf-8")
                for engine_label, report_after in (
                    ("python", audit_anchor_source(patched_vault, "vulnerable_vault.rs")),
                    ("rust-syn", audit_with_rust_engine(str(vault_path))),
                ):
                    close_remaining = [
                        f
                        for f in report_after["findings"]
                        if f["rule_id"] == "SOL-002" and "CloseVault.vault" in f["title"]
                    ]
                    self.assertEqual(close_remaining, [], f"CloseVault SOL-002 persisted in {engine_label}")

                check_close = _cargo_check_in_crate(patched_vault, crate_dir)
                self.assertEqual(
                    check_close.returncode,
                    0,
                    "Anchor 0.31.1 failed to compile packaged VSIX CloseVault SOL-002 Quick Fix:\n"
                    + (check_close.stderr or check_close.stdout)[-4000:],
                )

                # Negative: state struct without authority: Pubkey yields NO broken VSIX Quick Fix
                no_auth_path = ws_close / "no_auth_key.rs"
                no_auth_path.write_text(
                    SAMPLE_VULNERABLE_VAULT.replace("pub authority: Pubkey,", "pub manager: Pubkey,"),
                    encoding="utf-8",
                )
                neg_proc = subprocess.run(
                    ["node", "-e", node_runner, str(ext_dir), str(no_auth_path), "SOL-002", "48", "allow-empty"],
                    cwd=ws_close,
                    env=dict(os.environ, PYTHON_BIN=sys.executable),
                    text=True,
                    capture_output=True,
                    timeout=30,
                )
                self.assertEqual(neg_proc.returncode, 0, neg_proc.stdout + neg_proc.stderr)
                neg_res = json.loads(neg_proc.stdout)
                self.assertFalse(
                    neg_res["hasQuickFix"],
                    f"VSIX must not emit broken Quick Fix when state lacks authority: Pubkey: {neg_res}",
                )

    def test_github_actions_workflows_and_pr_comment_bot_e2e(self) -> None:
        audit_wf = (ROOT / ".github" / "workflows" / "solguard-audit.yml").read_text(encoding="utf-8")
        pr_wf = (ROOT / ".github" / "workflows" / "solguard-pr-review.yml").read_text(encoding="utf-8")

        for token in (
            "solguard_cli.py scan",
            "--format sarif",
            "--fix-preview",
            "github/codeql-action/upload-sarif@v3",
        ):
            self.assertIn(token, audit_wf)
        for token in (
            "solguard_cli.py scan",
            "pr_comment_bot.py",
            "--report-json solguard-report.json",
            "--diff-file pr_diff.patch",
            "github/codeql-action/upload-sarif@v3",
        ):
            self.assertIn(token, pr_wf)

        with tempfile.TemporaryDirectory(prefix="solguard-actions-e2e-") as tmp:
            repo = pathlib.Path(tmp)
            prog_dir = repo / "programs" / "vault" / "src"
            prog_dir.mkdir(parents=True)

            def git(*args: str) -> str:
                proc = subprocess.run(
                    ["git", *args],
                    cwd=repo,
                    env=dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull),
                    text=True,
                    capture_output=True,
                    timeout=30,
                )
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                return proc.stdout

            git("init", "-q")
            git("config", "user.name", "SolGuard Test")
            git("config", "user.email", "solguard@example.org")

            # Base commit: hardened vault
            lib_rs = prog_dir / "lib.rs"
            lib_rs.write_text(SAMPLE_SECURE_VAULT, encoding="utf-8")
            git("add", "programs/vault/src/lib.rs")
            git("commit", "-q", "-m", "base hardened vault")
            base_sha = git("rev-parse", "HEAD").strip()

            # PR commit: introduces vulnerable vault + SOL-011 & SOL-013 files
            lib_rs.write_text(SAMPLE_VULNERABLE_VAULT, encoding="utf-8")
            (prog_dir / "dup_mut.rs").write_text(SOL011_VULN_SRC, encoding="utf-8")
            (prog_dir / "sysvar.rs").write_text(SOL013_VULN_SRC, encoding="utf-8")
            git("add", "programs")
            git("commit", "-q", "-m", "pr with anchor vulns")
            head_sha = git("rev-parse", "HEAD").strip()

            diff_text = git("diff", "--unified=0", base_sha, head_sha, "--", "*.rs")
            diff_file = repo / "pr_diff.patch"
            diff_file.write_text(diff_text, encoding="utf-8")

            # Execute solguard-audit.yml SARIF gate
            sarif_file = repo / "solguard-results.sarif"
            audit_proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "solguard_cli.py"),
                    "scan",
                    "programs",
                    "--engine",
                    "auto",
                    "--format",
                    "sarif",
                    "--fix-preview",
                    "--fail-on",
                    "high",
                    "--output",
                    str(sarif_file),
                ],
                cwd=repo,
                text=True,
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(audit_proc.returncode, 1, audit_proc.stdout + audit_proc.stderr)
            sarif = json.loads(sarif_file.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            sarif_rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
            self.assertTrue({"SOL-001", "SOL-003", "SOL-011", "SOL-013"}.issubset(sarif_rule_ids))

            # Execute solguard-pr-review.yml JSON scan + pr_comment_bot.py --dry-run
            report_json = repo / "solguard-report.json"
            scan_proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "solguard_cli.py"),
                    "scan",
                    "programs",
                    "--engine",
                    "auto",
                    "--format",
                    "json",
                    "--fix-preview",
                    "--fail-on",
                    "none",
                    "-o",
                    str(report_json),
                ],
                cwd=repo,
                text=True,
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(scan_proc.returncode, 0, scan_proc.stdout + scan_proc.stderr)

            review_out = repo / "pr-review.json"
            bot_proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "pr_comment_bot.py"),
                    "programs",
                    "--report-json",
                    str(report_json),
                    "--diff-file",
                    str(diff_file),
                    "--fail-on",
                    "high",
                    "--dry-run",
                    "-o",
                    str(review_out),
                ],
                cwd=repo,
                text=True,
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(bot_proc.returncode, 1, bot_proc.stdout + bot_proc.stderr)
            review = json.loads(review_out.read_text(encoding="utf-8"))
            self.assertEqual(review["event"], "REQUEST_CHANGES")
            comment_bodies = "\n".join(c["body"] for c in review["comments"])
            self.assertIn("```suggestion", comment_bodies)
            for snippet in (
                "Signer<'info>",
                "pub authority: Signer<'info>,",
                "#[account(mut, has_one = authority)]",
                "ProgramError::ArithmeticOverflow",
                "constraint = user_a.key() != user_b.key()",
                "Sysvar<'info, Rent>",
            ):
                self.assertIn(snippet, comment_bodies)
            close_comments = [
                c for c in review["comments"] if "CloseVault.vault" in c["body"] and c["line"] == 47
            ]
            self.assertEqual(len(close_comments), 1, f"Expected line-47 CloseVault suggestion comment: {review['comments']}")
            self.assertIn("```suggestion\n    pub authority: Signer<'info>,\n    #[account(mut, has_one = authority)]\n```", close_comments[0]["body"])

            # Hardened follow-up commit passes both workflows with 0 inline comments
            lib_rs.write_text(SAMPLE_SECURE_VAULT, encoding="utf-8")
            (prog_dir / "dup_mut.rs").unlink()
            (prog_dir / "sysvar.rs").unlink()
            git("add", "-A", "programs")
            git("commit", "-q", "-m", "fix all findings")
            clean_diff = git("diff", "--unified=0", head_sha, "HEAD", "--", "*.rs")
            diff_file.write_text(clean_diff, encoding="utf-8")

            clean_scan = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "solguard_cli.py"),
                    "scan",
                    "programs",
                    "--engine",
                    "auto",
                    "--format",
                    "json",
                    "--fix-preview",
                    "--fail-on",
                    "high",
                    "-o",
                    str(report_json),
                ],
                cwd=repo,
                text=True,
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(clean_scan.returncode, 0, clean_scan.stdout + clean_scan.stderr)

            clean_bot = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "pr_comment_bot.py"),
                    "programs",
                    "--report-json",
                    str(report_json),
                    "--diff-file",
                    str(diff_file),
                    "--fail-on",
                    "high",
                    "--dry-run",
                    "-o",
                    str(review_out),
                ],
                cwd=repo,
                text=True,
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(clean_bot.returncode, 0, clean_bot.stdout + clean_bot.stderr)
            clean_review = json.loads(review_out.read_text(encoding="utf-8"))
            self.assertEqual(clean_review["event"], "COMMENT")
            self.assertEqual(clean_review["comments"], [])
            self.assertIn("Clean Pass", clean_review["body"])

    def test_pre_commit_hook_e2e_and_no_stale_ready_workaround(self) -> None:
        hook = ROOT / "scripts" / "solguard-pre-commit.sh"
        self.assertTrue(hook.is_file(), f"Missing pre-commit hook: {hook}")

        with tempfile.TemporaryDirectory(prefix="solguard-precommit-e2e-") as tmp:
            repo = pathlib.Path(tmp)
            prog_dir = repo / "programs" / "vault" / "src"
            prog_dir.mkdir(parents=True)

            def git(*args: str) -> str:
                proc = subprocess.run(
                    ["git", *args],
                    cwd=repo,
                    env=dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull),
                    text=True,
                    capture_output=True,
                    timeout=30,
                )
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                return proc.stdout

            git("init", "-q")
            git("config", "user.name", "SolGuard Test")
            git("config", "user.email", "solguard@example.org")

            lib_rs = prog_dir / "lib.rs"
            lib_rs.write_text(SAMPLE_VULNERABLE_VAULT, encoding="utf-8")
            git("add", "programs/vault/src/lib.rs")

            for engine in ("python", "rust-syn"):
                with self.subTest(case="vulnerable", engine=engine):
                    proc = subprocess.run(
                        ["bash", str(hook)],
                        cwd=repo,
                        env=dict(os.environ, SOLGUARD_ENGINE=engine, SOLGUARD_FAIL_ON="high"),
                        text=True,
                        capture_output=True,
                        timeout=45,
                    )
                    self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                    self.assertIn(f"[SolGuard:{engine}]", proc.stdout)
                    self.assertIn("Commit blocked", proc.stdout)
                    self.assertIn("has_one = authority", proc.stdout)
                    self.assertIn("checked_sub", proc.stdout)

            lib_rs.write_text(SAMPLE_SECURE_VAULT, encoding="utf-8")
            git("add", "programs/vault/src/lib.rs")

            for engine in ("python", "rust-syn"):
                with self.subTest(case="hardened", engine=engine):
                    proc = subprocess.run(
                        ["bash", str(hook)],
                        cwd=repo,
                        env=dict(os.environ, SOLGUARD_ENGINE=engine, SOLGUARD_FAIL_ON="high"),
                        text=True,
                        capture_output=True,
                        timeout=45,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    self.assertIn(f"[SolGuard:{engine}] PASS", proc.stdout)
                    self.assertIn("100/100", proc.stdout)

        # Lock #B3: startup scan populates Problems immediately; prohibit stale Ready->Save workaround text.
        banned_phrases = (
            "if the status reads ready, save the file",
            "if the status stays at ready, save the file",
        )
        for rel in (
            "README.md",
            "index.html",
            "demo_submission/DEMO_DAY_DECK.html",
            "demo_submission/DEMO_DAY_PITCH_SCRIPT.md",
        ):
            lowered = (ROOT / rel).read_text(encoding="utf-8").lower()
            for phrase in banned_phrases:
                self.assertNotIn(phrase, lowered, f"Stale Ready->Save workaround found in {rel}")


if __name__ == "__main__":
    unittest.main()
