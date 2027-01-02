#!/usr/bin/env python3
"""The installed extension can scan with the Python modules inside the VSIX."""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import tempfile
import unittest
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
VSIX = ROOT / "vscode-extension" / "solguard-vscode-2.0.0.vsix"
MODULES = (
    "auditor.py",
    "patch_suggester.py",
    "rust_engine_bridge.py",
    "rust_ast.py",
)


class TestVsixBundlesAuditor(unittest.TestCase):
    def test_archive_matches_repo_modules(self) -> None:
        self.assertTrue(VSIX.is_file(), VSIX)
        with zipfile.ZipFile(VSIX) as archive:
            self.assertIsNone(archive.testzip())
            readme = archive.read("extension/README.md")
            self.assertIn(b"solguard.cliDir", readme)
            self.assertIn(b"The VSIX bundles", readme)
            self.assertNotIn(b"does not bundle", readme)
            self.assertNotIn(b"needs Python 3.11+ and a local checkout", readme)
            self.assertNotIn(b"separate from the VSIX", readme)
            for name in MODULES:
                self.assertEqual(
                    archive.read(f"extension/{name}"),
                    (ROOT / name).read_bytes(),
                    name,
                )

    def test_resolver_prefers_cli_dir_then_workspace_then_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            staging = pathlib.Path(temp)
            with zipfile.ZipFile(VSIX) as archive:
                archive.extractall(staging)
            extension_dir = staging / "extension"
            empty = staging / "empty-workspace"
            empty.mkdir()
            checkout = staging / "checkout"
            checkout.mkdir()
            for name in MODULES:
                (checkout / name).write_text(f"# {name}\n", encoding="utf-8")
            script = r"""
const fs = require('fs');
const path = require('path');
const { resolveSolGuardDir } = require(process.argv[1]);
const extensionDir = process.argv[2];
const workspace = process.argv[3];
const checkout = process.argv[4];
const bundled = resolveSolGuardDir('', extensionDir, workspace);
const fromWorkspace = resolveSolGuardDir('', extensionDir, checkout);
const override = resolveSolGuardDir(checkout, extensionDir, workspace);
if (bundled !== extensionDir) throw new Error('bundle ' + bundled);
if (fromWorkspace !== checkout) throw new Error('workspace ' + fromWorkspace);
if (override !== checkout) throw new Error('override ' + override);
const missing = resolveSolGuardDir(path.join(workspace, 'missing'), extensionDir, workspace);
if (missing !== extensionDir) throw new Error('fallback ' + missing);
"""
            result = subprocess.run(
                [
                    "node",
                    "-e",
                    script,
                    str(ROOT / "vscode-extension" / "out" / "scanner.js"),
                    str(extension_dir),
                    str(empty),
                    str(checkout),
                ],
                capture_output=True,
                text=True,
                check=False,
                env=dict(os.environ),
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

            scan = subprocess.run(
                [
                    "python3",
                    "-c",
                    "import sys; sys.path.insert(0, sys.argv[1]); "
                    "import auditor, patch_suggester, rust_engine_bridge, rust_ast; "
                    "report = auditor.audit_anchor_source('pub fn x() {}', 'lib.rs'); "
                    "assert 'findings' in report; print('bundled-import-ok')",
                    str(extension_dir),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(scan.returncode, 0, scan.stdout + scan.stderr)
            self.assertIn("bundled-import-ok", scan.stdout)

    def test_package_manifest_describes_the_bundle(self) -> None:
        package = json.loads((ROOT / "vscode-extension" / "package.json").read_text(encoding="utf-8"))
        props = package["contributes"]["configuration"]["properties"]
        description = props["solguard.cliDir"]["description"]
        self.assertIn("bundled", description)
        self.assertIn("auditor.py", description)
        self.assertIn("solguard.rustBin", props)
        self.assertIn("PATH", props["solguard.rustBin"]["description"])
        self.assertIn("~/.cargo/bin", props["solguard.rustBin"]["description"])
        gpu_desc = props["solguard.gpuTriageUrl"]["description"]
        self.assertIn("/api/gpu-triage", gpu_desc)
        self.assertIn("confirmation", gpu_desc.lower())
        commands = {c["command"]: c["title"] for c in package["contributes"]["commands"]}
        self.assertIn("solguard.selectEngine", commands)
        self.assertIn("solguard.aiTriageFinding", commands)
        self.assertNotIn("Local GPU", commands["solguard.aiTriageFinding"])

    def test_vsix_blocks_stale_quickfix_and_classifies_remote_gpu_targets(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            staging = pathlib.Path(temp)
            with zipfile.ZipFile(VSIX) as archive:
                archive.extractall(staging)
            extension_dir = staging / "extension"
            script = r"""
const Module = require('module');
const origLoad = Module._load;
class Position { constructor(line, character) { this.line = line; this.character = character; } }
class Range {
  constructor(a, b, c, d) {
    if (a instanceof Position && b instanceof Position) { this.start = a; this.end = b; }
    else { this.start = new Position(a, b); this.end = new Position(c, d); }
  }
}
class WorkspaceEdit { constructor() { this.edits = []; } replace(u, r, t) { this.edits.push({ u, r, t }); } }
class CodeAction { constructor(title, kind) { this.title = title; this.kind = kind; } }
const vscodeMock = {
  CodeActionKind: { QuickFix: { value: 'quickfix' } },
  Position, Range, WorkspaceEdit, CodeAction,
  workspace: { getConfiguration: () => ({ get: (k, d) => k === 'gpuTriageUrl' ? 'https://solguard.dtmino.com/api/gpu-triage' : d }) },
};
Module._load = function (req) { return req === 'vscode' ? vscodeMock : origLoad.apply(this, arguments); };

const { describeGpuTriageTarget } = require(process.argv[1]);
const { evaluatePatchFreshness, SolGuardCodeActionProvider } = require(process.argv[2]);

const remote = describeGpuTriageTarget('https://solguard.dtmino.com/api/gpu-triage');
if (!remote.isRemote || !remote.isStudioProxy || remote.scopeCode !== 'full_file') {
  throw new Error('bad remote classification: ' + JSON.stringify(remote));
}
if (remote.titlePrefix.includes('Local GPU') || remote.actionLabel.includes('Local GPU')) {
  throw new Error('remote target still labeled Local GPU: ' + JSON.stringify(remote));
}

const origLines = ['fn f() {', '    vault.balance = vault.balance - amount;', '}'];
const editedLines = ['fn f() {', '    vault.balance = vault.balance.saturating_sub(amount);', '}'];
const makeDoc = (lines, version) => ({
  uri: { fsPath: '/tmp/v.rs' },
  version,
  lineCount: lines.length,
  lineAt: (i) => ({ lineNumber: i, text: lines[i], range: new Range(i, 0, i, lines[i].length) }),
  getText: () => lines.join('\n'),
});
const patch = {
  start_line: 2,
  end_line: 2,
  summary: 'Use checked_sub',
  original_lines: [origLines[1]],
  patched_lines: ['    vault.balance = vault.balance.checked_sub(amount).ok_or(anchor_lang::prelude::ProgramError::ArithmeticOverflow)?;'],
  confidence: 'high',
};
const snap = { version: 1, text: origLines.join('\n'), lineCount: 3, auditedAt: Date.now() };
if (!evaluatePatchFreshness(makeDoc(origLines, 1), patch, snap).fresh) {
  throw new Error('expected fresh patch');
}
if (evaluatePatchFreshness(makeDoc(editedLines, 2), patch, snap).fresh) {
  throw new Error('expected stale patch on edited line');
}
if (evaluatePatchFreshness(makeDoc(origLines, 2), patch, snap).fresh) {
  throw new Error('expected stale patch on version drift');
}
const prov = new SolGuardCodeActionProvider(
  new Map([['/tmp/v.rs', [{ rule_id: 'SOL-003', line: 2, patch }]]]),
  new Map([['/tmp/v.rs', snap]])
);
const staleActions = prov.provideCodeActions(makeDoc(editedLines, 2), new Range(1, 0, 1, 10), { diagnostics: [] });
const qf = staleActions.find(a => a.title.includes('Quick Fix [SOL-003]'));
if (!qf || !qf.disabled || qf.edit) {
  throw new Error('stale Quick Fix must be disabled without edit: ' + JSON.stringify(qf));
}
const ai = staleActions.find(a => a.command && a.command.command === 'solguard.aiTriageFinding');
if (!ai || ai.title.includes('Local GPU') || !ai.title.includes('solguard.dtmino.com') || !ai.title.includes('full file')) {
  throw new Error('remote AI CodeAction must disclose destination and scope: ' + JSON.stringify(ai));
}
console.log('vsix-state-and-privacy-ok');
"""
            res = subprocess.run(
                [
                    "node",
                    "-e",
                    script,
                    str(extension_dir / "out" / "scanner.js"),
                    str(extension_dir / "out" / "codeActions.js"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("vsix-state-and-privacy-ok", res.stdout)

    def test_vsix_auto_discovers_rust_bin_without_clidir(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            staging = pathlib.Path(temp)
            with zipfile.ZipFile(VSIX) as archive:
                archive.extractall(staging)
            extension_dir = staging / "extension"
            fake_home = staging / "home"
            cargo_bin = fake_home / ".cargo" / "bin"
            cargo_bin.mkdir(parents=True)
            cargo_ast = cargo_bin / "solguard-ast"
            cargo_ast.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            cargo_ast.chmod(0o755)
            custom_ast = staging / "solguard-ast-custom"
            custom_ast.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            custom_ast.chmod(0o755)
            empty_ws = staging / "empty-ws"
            empty_ws.mkdir()

            script = r"""
const { resolveRustEngineBin } = require(process.argv[1]);
const extDir = process.argv[2];
const ws = process.argv[3];
const home = process.argv[4];
const cargoAst = process.argv[5];
const customAst = process.argv[6];
const env = { HOME: home, PATH: '' };
const fromCargo = resolveRustEngineBin('', extDir, extDir, ws, env);
if (fromCargo !== cargoAst) throw new Error('cargo ' + fromCargo);
const fromSetting = resolveRustEngineBin(customAst, extDir, extDir, ws, env);
if (fromSetting !== customAst) throw new Error('setting ' + fromSetting);
"""
            res = subprocess.run(
                [
                    "node",
                    "-e",
                    script,
                    str(extension_dir / "out" / "scanner.js"),
                    str(extension_dir),
                    str(empty_ws),
                    str(fake_home),
                    str(cargo_ast),
                    str(custom_ast),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_vsix_review_contract_and_atomic_file_sources(self) -> None:
        with tempfile.TemporaryDirectory(prefix="solguard-vsix-review-") as temp:
            staging = pathlib.Path(temp)
            with zipfile.ZipFile(VSIX) as archive:
                archive.extractall(staging)
            extension_dir = staging / "extension"
            ws = staging / "ws"
            ws.mkdir()
            sample = ws / "vault.rs"
            sample.write_text(
                "use anchor_lang::prelude::*;\n"
                "#[program]\n"
                "pub mod v {\n"
                "    use super::*;\n"
                "    pub fn w(ctx: Context<W>, a: u64) -> Result<()> {\n"
                "        ctx.accounts.vault.balance -= a;\n"
                "        Ok(())\n"
                "    }\n"
                "}\n"
                "#[derive(Accounts)]\n"
                "pub struct W<'info> {\n"
                "    #[account(mut)]\n"
                "    pub vault: Account<'info, V>,\n"
                "    pub authority: AccountInfo<'info>,\n"
                "}\n"
                "#[account]\n"
                "pub struct V { pub authority: Pubkey, pub balance: u64 }\n",
                encoding="utf-8",
            )
            script = r"""
const Module = require('module');
const origLoad = Module._load;
const vscodeMock = {
  DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2, Hint: 3 },
  CodeActionKind: { QuickFix: { value: 'quickfix' } },
  Range: class { constructor(a,b,c,d){ this.start={line:a,character:b}; this.end={line:c,character:d}; } },
  Diagnostic: class { constructor(r,m,s){ this.range=r; this.message=m; this.severity=s; } },
};
Module._load = function (req) { return req === 'vscode' ? vscodeMock : origLoad.apply(this, arguments); };
const { evaluateScanReview } = require(process.argv[1]);
const { runSolGuardScan } = require(process.argv[2]);
const extDir = process.argv[3];
const wsDir = process.argv[4];
(async () => {
  const rParse = evaluateScanReview({ files_scanned: ['bad.rs'], total_findings: 0, parse_warnings: ['bad.rs:1: syn parse error: eof'] });
  if (!rParse.reviewRequired || !rParse.incomplete) throw new Error('parse_warnings must force review');
  const rScope = evaluateScanReview({ files_scanned: ['notes.rs'], total_findings: 0, scope_warnings: ['notes.rs — Rust scope could not be confirmed'] });
  if (!rScope.reviewRequired || !rScope.incomplete) throw new Error('scope_warnings must force review');
  const rEmpty = evaluateScanReview({ files_scanned: [], total_findings: 0 });
  if (!rEmpty.reviewRequired || !rEmpty.incomplete) throw new Error('empty files_scanned must force review');
  const rClean = evaluateScanReview({ files_scanned: ['safe.rs'], total_findings: 0, parse_warnings: [], scope_warnings: [] });
  if (rClean.reviewRequired) throw new Error('clean scan should not require review');
  const rep = await runSolGuardScan(wsDir, 'python3', extDir, 'python');
  if (!rep.file_sources || !rep.file_sources['vault.rs'] || !rep.file_sources['vault.rs'].includes('vault.balance -= a')) {
    throw new Error('runSolGuardScan must return atomic file_sources for workspace findings');
  }
  console.log('vsix-review-and-sources-ok');
})().catch((e) => { console.error(e); process.exit(1); });
"""
            res = subprocess.run(
                [
                    "node",
                    "-e",
                    script,
                    str(extension_dir / "out" / "extension.js"),
                    str(extension_dir / "out" / "scanner.js"),
                    str(extension_dir),
                    str(ws),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("vsix-review-and-sources-ok", res.stdout)


if __name__ == "__main__":
    unittest.main()
