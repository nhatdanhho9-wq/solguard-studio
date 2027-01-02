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
    "rust_engine/src/init_guard.json",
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
                (checkout / name).parent.mkdir(parents=True, exist_ok=True)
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

    def test_vsix_multiroot_unreadable_and_gpu_session_binding(self) -> None:
        with tempfile.TemporaryDirectory(prefix="solguard-vsix-b2b4b5-") as temp:
            staging = pathlib.Path(temp)
            with zipfile.ZipFile(VSIX) as archive:
                archive.extractall(staging)
            extension_dir = staging / "extension"
            ws_clean = staging / "ws"
            ws_prefix = staging / "ws-extra"
            ws_vuln = staging / "folder-b"
            ws_unreadable = staging / "folder-unreadable"
            for d in (ws_clean, ws_prefix, ws_vuln, ws_unreadable):
                d.mkdir(parents=True)
            safe_src = (
                "use anchor_lang::prelude::*;\n"
                "#[program]\n"
                "pub mod safe_m {\n"
                "    use super::*;\n"
                "    pub fn ok_fn(ctx: Context<OkCtx>) -> Result<()> { Ok(()) }\n"
                "}\n"
                "#[derive(Accounts)]\n"
                "pub struct OkCtx<'info> { pub authority: Signer<'info> }\n"
            )
            vuln_src = (
                "use anchor_lang::prelude::*;\n"
                "#[program]\n"
                "pub mod v {\n"
                "    use super::*;\n"
                "    pub fn w(ctx: Context<W>, a: u64) -> Result<()> {\n"
                "        ctx.accounts.vault.balance = ctx.accounts.vault.balance - a;\n"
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
                "pub struct V { pub authority: Pubkey, pub balance: u64 }\n"
            )
            (ws_clean / "safe.rs").write_text(safe_src, encoding="utf-8")
            (ws_prefix / "sibling.rs").write_text(vuln_src, encoding="utf-8")
            (ws_vuln / "vault.rs").write_text(vuln_src, encoding="utf-8")
            (ws_unreadable / "safe.rs").write_text(safe_src, encoding="utf-8")
            locked_file = ws_unreadable / "locked.rs"
            locked_file.write_text(vuln_src, encoding="utf-8")
            locked_dir = ws_unreadable / "locked_dir"
            locked_dir.mkdir()
            (locked_dir / "inner.rs").write_text(vuln_src, encoding="utf-8")
            locked_file.chmod(0o000)
            locked_dir.chmod(0o000)

            script = r"""
const fs = require('fs');
const http = require('http');
const Module = require('module');
const path = require('path');

class Position { constructor(line, character) { this.line = line; this.character = character; } }
class Range {
  constructor(a, b, c, d) {
    if (a instanceof Position) { this.start = a; this.end = b; }
    else { this.start = new Position(a, b); this.end = new Position(c, d); }
  }
}
class Uri { constructor(p, s = 'file') { this.fsPath = p; this.path = p; this.scheme = s; } static file(p) { return new Uri(p); } static parse(v) { return new Uri(v, 'https'); } }
class Diagnostic { constructor(r, m, s = 0) { this.range = r; this.message = m; this.severity = s; } }
class WorkspaceEdit { constructor() { this.edits = []; } replace(u, r, t) { this.edits.push({ u, r, t }); } }
class CodeAction { constructor(t, k) { this.title = t; this.kind = k; } }
class MarkdownString { constructor(v = '') { this.value = v; } appendMarkdown(v) { this.value += v; return this; } appendCodeblock(v) { this.value += v; return this; } }
class Hover { constructor(c, r) { this.contents = c; this.range = r; } }

function makeDoc(filePath, text, version = 1) {
  const lines = text.split(/\r?\n/);
  return {
    uri: Uri.file(filePath), fileName: filePath, languageId: 'rust', version, isDirty: false,
    lineCount: lines.length,
    lineAt: (i) => ({ lineNumber: i, text: lines[i] || '', range: new Range(i, 0, i, (lines[i] || '').length) }),
    getText: () => text,
  };
}

const diagnosticMap = new Map();
const commands = new Map();
const providers = {};
const statusBars = [];
let gpuUrl = 'http://127.0.0.1:8100';
let wsFolders = [];
const vscodeMock = {
  DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2, Hint: 3 },
  StatusBarAlignment: { Left: 1 },
  ViewColumn: { Active: -1 },
  ConfigurationTarget: { Global: 1 },
  CodeActionKind: { QuickFix: { value: 'quickfix' } },
  Position, Range, Uri, Diagnostic, WorkspaceEdit, CodeAction, MarkdownString, Hover,
  languages: {
    createDiagnosticCollection: () => ({ set: (u, d) => diagnosticMap.set(u.fsPath, d || []), delete: (u) => diagnosticMap.delete(u.fsPath), clear: () => diagnosticMap.clear(), dispose() {} }),
    registerCodeActionsProvider: (_s, p) => { providers.ca = p; return { dispose() {} }; },
    registerHoverProvider: (_s, p) => { providers.h = p; return { dispose() {} }; },
  },
  commands: { registerCommand: (c, cb) => { commands.set(c, cb); return { dispose() {} }; } },
  window: {
    activeTextEditor: undefined,
    createStatusBarItem: () => { const s = { text: '', show() {}, dispose() {} }; statusBars.push(s); return s; },
    createOutputChannel: () => ({ appendLine() {}, dispose() {} }),
    showInformationMessage: async () => {},
    showWarningMessage: async (_m, ...rest) => { const items = typeof rest[0] === 'object' ? rest.slice(1) : rest; return items[0]; },
    showErrorMessage: async () => {},
    createWebviewPanel: () => ({ webview: { html: '' } }),
  },
  workspace: {
    textDocuments: [],
    get workspaceFolders() { return wsFolders; },
    getConfiguration: () => ({ get: (k, d) => k === 'cliDir' ? '' : k === 'auditOnSave' ? false : k === 'engine' ? 'python' : k === 'gpuTriageUrl' ? gpuUrl : d }),
    onDidOpenTextDocument: () => ({ dispose() {} }),
    onDidSaveTextDocument: () => ({ dispose() {} }),
    onDidCloseTextDocument: () => ({ dispose() {} }),
  },
};
const origLoad = Module._load;
Module._load = function (req) { return req === 'vscode' ? vscodeMock : origLoad.apply(this, arguments); };

const extDir = process.argv[1];
const wsClean = process.argv[2];
const wsPrefix = process.argv[3];
const wsVuln = process.argv[4];
const wsUnreadable = process.argv[5];
const ext = require(path.join(extDir, 'out', 'extension.js'));

(async () => {
  const api = ext.activate({ subscriptions: [], extensionPath: extDir });

  // #B2: unreadable file & unreadable dir force REVIEW in packaged VSIX
  wsFolders = [{ uri: Uri.file(wsUnreadable), name: 'folder-unreadable' }];
  const unRep = await api.auditWorkspace();
  if (!unRep || unRep.grade !== 'REVIEW' || unRep.security_score !== null) {
    throw new Error('Expected REVIEW on unreadable workspace: ' + JSON.stringify(unRep));
  }
  if (!statusBars[0].text.includes('Review') || statusBars[0].text.includes('Clean')) {
    throw new Error('Unexpected status bar for unreadable workspace: ' + statusBars[0].text);
  }
  const lockedFileDiags = diagnosticMap.get(path.join(wsUnreadable, 'locked.rs')) || [];
  const lockedDirDiags = diagnosticMap.get(path.join(wsUnreadable, 'locked_dir')) || [];
  if (!lockedFileDiags.some(d => d.code === 'SOL-REVIEW') || !lockedDirDiags.some(d => d.code === 'SOL-REVIEW')) {
    throw new Error('Missing [REVIEW] diagnostics for unreadable file/dir');
  }

  // #B4: multi-root scan & scoped clearing preserve unscanned sibling & prefix-similar folders
  const vulnFile = path.join(wsVuln, 'vault.rs');
  const siblingFile = path.join(wsPrefix, 'sibling.rs');
  const vulnText = fs.readFileSync(vulnFile, 'utf-8');
  await api.auditDocument(makeDoc(vulnFile, vulnText, 1));
  await api.auditDocument(makeDoc(siblingFile, vulnText, 1));
  const beforeB = (diagnosticMap.get(vulnFile) || []).length;
  const beforeSib = (diagnosticMap.get(siblingFile) || []).length;
  wsFolders = [{ uri: Uri.file(wsClean), name: 'ws' }];
  await api.auditWorkspace();
  if ((diagnosticMap.get(vulnFile) || []).length !== beforeB) {
    throw new Error('Clean folder scan wiped unscanned folder-b diagnostics');
  }
  if ((diagnosticMap.get(siblingFile) || []).length !== beforeSib) {
    throw new Error('Clean ws scan wiped prefix-similar ws-extra diagnostics');
  }
  wsFolders = [{ uri: Uri.file(wsClean), name: 'ws' }, { uri: Uri.file(wsVuln), name: 'folder-b' }];
  const mrRep = await api.auditWorkspace();
  if (!mrRep || mrRep.total_findings < 3 || (diagnosticMap.get(vulnFile) || []).length < 3) {
    throw new Error('Multi-root scan missed folder-b findings: ' + JSON.stringify(mrRep));
  }

  // #B5: GPU CodeAction carries scanSeq and rejects stale invocation after re-audit
  let reqCount = 0;
  const srv = http.createServer((req, res) => {
    req.resume();
    req.on('end', () => {
      reqCount += 1;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, triage_verdict: 'TRUE_POSITIVE', confidence: 0.9, model: 'Qwen/Test', latency_ms: 12, cost_usd: 0, deterministic_engine_untouched: true, risk_summary: 'r', recommended_rust_fix: 'f' }));
    });
  });
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  try {
    gpuUrl = `http://127.0.0.1:${srv.address().port}/api/gpu-triage`;
    const doc1 = makeDoc(vulnFile, vulnText, 1);
    vscodeMock.workspace.textDocuments = [doc1];
    vscodeMock.window.activeTextEditor = { document: doc1 };
    await api.auditDocument(doc1);
    const snap1 = api.auditStateStore.get(vulnFile);
    const sol003 = (api.findingsStore.get(vulnFile) || []).find(f => f.rule_id === 'SOL-003');
    const actions = providers.ca.provideCodeActions(doc1, new Range(sol003.line - 1, 0, sol003.line - 1, 40), { diagnostics: diagnosticMap.get(vulnFile) || [] });
    const ai = actions.find(a => a.command && a.command.command === 'solguard.aiTriageFinding');
    if (!ai || ai.command.arguments[2] !== snap1.scanSeq) {
      throw new Error('GPU CodeAction missing scanSeq arg: ' + JSON.stringify(ai && ai.command));
    }
    const doc2 = makeDoc(vulnFile, vulnText.replace('pub struct V', '// NEW_SESSION\npub struct V'), 2);
    await api.auditDocument(doc2);
    await commands.get('solguard.aiTriageFinding')(...ai.command.arguments);
    if (reqCount !== 0) {
      throw new Error('Stale GPU CodeAction sent HTTP request across sessions');
    }
  } finally {
    await new Promise(r => srv.close(r));
  }
  console.log('vsix-b2b4b5-ok');
})().catch((e) => { console.error(e); process.exit(1); });
"""
            try:
                res = subprocess.run(
                    [
                        "node",
                        "-e",
                        script,
                        str(extension_dir),
                        str(ws_clean),
                        str(ws_prefix),
                        str(ws_vuln),
                        str(ws_unreadable),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertIn("vsix-b2b4b5-ok", res.stdout)
            finally:
                locked_file.chmod(0o644)
                locked_dir.chmod(0o755)

    def test_vsix_preserves_unsaved_editor_buffers_during_workspace_scan(self) -> None:
        with tempfile.TemporaryDirectory(prefix="solguard-vsix-dirty-ws-") as temp:
            staging = pathlib.Path(temp)
            with zipfile.ZipFile(VSIX) as archive:
                archive.extractall(staging)
            extension_dir = staging / "extension"
            ws_a = staging / "ws-a"
            ws_b = staging / "ws-b"
            ws_a.mkdir()
            ws_b.mkdir()
            safe_src = (
                "use anchor_lang::prelude::*;\n"
                "#[program]\n"
                "pub mod safe_m {\n"
                "    use super::*;\n"
                "    pub fn ok_fn(ctx: Context<OkCtx>) -> Result<()> { Ok(()) }\n"
                "}\n"
                "#[derive(Accounts)]\n"
                "pub struct OkCtx<'info> { pub authority: Signer<'info> }\n"
            )
            vuln_src = (
                "use anchor_lang::prelude::*;\n"
                "#[program]\n"
                "pub mod v {\n"
                "    use super::*;\n"
                "    pub fn w(ctx: Context<W>, a: u64) -> Result<()> {\n"
                "        ctx.accounts.vault.balance = ctx.accounts.vault.balance - a;\n"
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
                "pub struct V { pub authority: Pubkey, pub balance: u64 }\n"
            )
            (ws_a / "vault.rs").write_text(safe_src, encoding="utf-8")
            (ws_b / "scope.rs").write_text(safe_src, encoding="utf-8")

            script = r"""
const Module = require('module');
const path = require('path');

class Position { constructor(line, character) { this.line = line; this.character = character; } }
class Range {
  constructor(a, b, c, d) {
    if (a instanceof Position) { this.start = a; this.end = b; }
    else { this.start = new Position(a, b); this.end = new Position(c, d); }
  }
}
class Uri { constructor(p, s = 'file') { this.fsPath = p; this.path = p; this.scheme = s; } static file(p) { return new Uri(p); } static parse(v) { return new Uri(v, 'https'); } }
class Diagnostic { constructor(r, m, s = 0) { this.range = r; this.message = m; this.severity = s; } }
class WorkspaceEdit { constructor() { this.edits = []; } replace(u, r, t) { this.edits.push({ u, r, t }); } }
class CodeAction { constructor(t, k) { this.title = t; this.kind = k; } }
class MarkdownString { constructor(v = '') { this.value = v; } appendMarkdown(v) { this.value += v; return this; } appendCodeblock(v) { this.value += v; return this; } }
class Hover { constructor(c, r) { this.contents = c; this.range = r; } }

function makeDoc(filePath, text, version = 1, isDirty = false) {
  const lines = text.split(/\r?\n/);
  return {
    uri: Uri.file(filePath), fileName: filePath, languageId: 'rust', version, isDirty,
    lineCount: lines.length,
    lineAt: (i) => ({ lineNumber: i, text: lines[i] || '', range: new Range(i, 0, i, (lines[i] || '').length) }),
    getText: () => text,
  };
}

const diagnosticMap = new Map();
const providers = {};
const statusBars = [];
let wsFolders = [];
const vscodeMock = {
  DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2, Hint: 3 },
  StatusBarAlignment: { Left: 1 }, ViewColumn: { Active: -1 }, ConfigurationTarget: { Global: 1 },
  CodeActionKind: { QuickFix: { value: 'quickfix' } },
  Position, Range, Uri, Diagnostic, WorkspaceEdit, CodeAction, MarkdownString, Hover,
  languages: {
    createDiagnosticCollection: () => ({ set: (u, d) => diagnosticMap.set(u.fsPath, d || []), delete: (u) => diagnosticMap.delete(u.fsPath), clear: () => diagnosticMap.clear(), dispose() {} }),
    registerCodeActionsProvider: (_s, p) => { providers.ca = p; return { dispose() {} }; },
    registerHoverProvider: (_s, p) => { providers.h = p; return { dispose() {} }; },
  },
  commands: { registerCommand: () => ({ dispose() {} }) },
  window: {
    activeTextEditor: undefined,
    createStatusBarItem: () => { const s = { text: '', show() {}, dispose() {} }; statusBars.push(s); return s; },
    createOutputChannel: () => ({ appendLine() {}, dispose() {} }),
    showInformationMessage: async () => {},
    showWarningMessage: async () => {},
    showErrorMessage: async () => {},
  },
  workspace: {
    textDocuments: [],
    get workspaceFolders() { return wsFolders; },
    getConfiguration: () => ({ get: (k, d) => k === 'cliDir' ? '' : k === 'auditOnSave' ? false : k === 'engine' ? 'python' : d }),
    onDidOpenTextDocument: () => ({ dispose() {} }),
    onDidSaveTextDocument: () => ({ dispose() {} }),
    onDidCloseTextDocument: () => ({ dispose() {} }),
  },
};
const origLoad = Module._load;
Module._load = function (req) { return req === 'vscode' ? vscodeMock : origLoad.apply(this, arguments); };

const extDir = process.argv[1];
const wsA = process.argv[2];
const wsB = process.argv[3];
const vulnSrc = process.argv[4];
const ext = require(path.join(extDir, 'out', 'extension.js'));

(async () => {
  const api = ext.activate({ subscriptions: [], extensionPath: extDir });
  const fileA = path.join(wsA, 'vault.rs');
  const fileB = path.join(wsB, 'scope.rs');
  const dirtyDocA = makeDoc(fileA, vulnSrc, 2, true);
  const dirtyDocB = makeDoc(fileB, 'implementation;\n', 2, true);
  vscodeMock.workspace.textDocuments = [dirtyDocA];
  vscodeMock.window.activeTextEditor = { document: dirtyDocA };
  wsFolders = [{ uri: Uri.file(wsA), name: 'ws-a' }];

  // Clean disk + dirty vulnerable editor: auditDocument then auditWorkspace must NOT clear diagnostics or report Clean 100/100
  const docRep = await api.auditDocument(dirtyDocA);
  if (!docRep || docRep.total_findings < 3) throw new Error('expected dirty doc findings');
  const wsRep = await api.auditWorkspace();
  if (!wsRep || wsRep.total_findings < 3 || wsRep.security_score === 100) {
    throw new Error('workspace scan wiped dirty editor findings: ' + JSON.stringify(wsRep));
  }
  if ((diagnosticMap.get(fileA) || []).length < 3 || statusBars[0].text.includes('Clean') || statusBars[0].text.includes('100/100')) {
    throw new Error('dirty diagnostics or status broken after workspace scan: ' + statusBars[0].text);
  }
  const sol003 = (api.findingsStore.get(fileA) || []).find(f => f.rule_id === 'SOL-003');
  const actions = providers.ca.provideCodeActions(dirtyDocA, new Range(sol003.line - 1, 0, sol003.line - 1, 40), { diagnostics: diagnosticMap.get(fileA) || [] });
  const qf = actions.find(a => a.title.includes('Quick Fix [SOL-003]'));
  if (!qf || !qf.edit || qf.disabled) {
    throw new Error('Quick Fix should remain enabled for audited dirty buffer: ' + JSON.stringify(qf));
  }

  // Multi-root with dirty unconfirmed Rust in ws-b forces REVIEW
  vscodeMock.workspace.textDocuments = [dirtyDocA, dirtyDocB];
  wsFolders = [{ uri: Uri.file(wsA), name: 'ws-a' }, { uri: Uri.file(wsB), name: 'ws-b' }];
  const mrRep = await api.auditWorkspace();
  if (!mrRep || mrRep.grade !== 'REVIEW' || mrRep.security_score !== null || mrRep.total_findings < 3) {
    throw new Error('multi-root dirty REVIEW failed: ' + JSON.stringify(mrRep));
  }
  if (!(diagnosticMap.get(fileB) || []).some(d => d.code === 'SOL-REVIEW')) {
    throw new Error('missing SOL-REVIEW diagnostic for dirty incomplete file in ws-b');
  }
  console.log('vsix-dirty-ws-ok');
})().catch((e) => { console.error(e); process.exit(1); });
"""
            res = subprocess.run(
                ["node", "-e", script, str(extension_dir), str(ws_a), str(ws_b), vuln_src],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("vsix-dirty-ws-ok", res.stdout)


if __name__ == "__main__":
    unittest.main()
