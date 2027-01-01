"use strict";

const assert = require("assert");
const fs = require("fs");
const Module = require("module");
const os = require("os");
const path = require("path");

const EXT_ROOT = path.resolve(__dirname, "..");
const SOLGUARD_ROOT = path.resolve(EXT_ROOT, "..");

// Lightweight faithful VS Code API host harness for headless verification
function createVscodeMock() {
  const registeredProviders = { codeActions: null, hover: null };
  const registeredCommands = new Map();
  const diagnosticMap = new Map();
  const openedDocs = [];
  const statusBarItems = [];

  class Position {
    constructor(line, character) {
      this.line = line;
      this.character = character;
    }
  }
  class Range {
    constructor(a, b, c, d) {
      if (a instanceof Position && b instanceof Position) {
        this.start = a;
        this.end = b;
      } else {
        this.start = new Position(a, b);
        this.end = new Position(c, d);
      }
    }
    contains(pos) {
      return pos.line >= this.start.line && pos.line <= this.end.line;
    }
  }
  class Uri {
    constructor(fsPath, scheme = "file") {
      this.fsPath = fsPath;
      this.path = fsPath;
      this.scheme = scheme;
    }
    static file(p) {
      return new Uri(p, "file");
    }
    static parse(v) {
      return new Uri(v, "https");
    }
    toString() {
      return `${this.scheme}://${this.fsPath}`;
    }
  }
  class Diagnostic {
    constructor(range, message, severity = 0) {
      this.range = range;
      this.message = message;
      this.severity = severity;
    }
  }
  class WorkspaceEdit {
    constructor() {
      this.edits = [];
    }
    replace(uri, range, newText) {
      this.edits.push({ type: "replace", uri, range, newText });
    }
    insert(uri, position, newText) {
      this.edits.push({ type: "insert", uri, position, newText });
    }
  }
  class CodeAction {
    constructor(title, kind) {
      this.title = title;
      this.kind = kind;
    }
  }
  class MarkdownString {
    constructor(value = "") {
      this.value = value;
      this.isTrusted = false;
    }
    appendMarkdown(v) {
      this.value += v;
      return this;
    }
    appendCodeblock(v, lang = "") {
      this.value += `\n\`\`\`${lang}\n${v}\n\`\`\`\n`;
      return this;
    }
  }
  class Hover {
    constructor(contents, range) {
      this.contents = contents;
      this.range = range;
    }
  }

  const vscodeMock = {
    DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2, Hint: 3 },
    StatusBarAlignment: { Left: 1, Right: 2 },
    CodeActionKind: { QuickFix: { value: "quickfix" } },
    Position,
    Range,
    Uri,
    Diagnostic,
    WorkspaceEdit,
    CodeAction,
    MarkdownString,
    Hover,
    languages: {
      createDiagnosticCollection(name) {
        return {
          name,
          set(uri, diags) {
            diagnosticMap.set(uri.fsPath, diags || []);
          },
          delete(uri) {
            diagnosticMap.delete(uri.fsPath);
          },
          clear() {
            diagnosticMap.clear();
          },
          dispose() {},
        };
      },
      registerCodeActionsProvider(_sel, provider) {
        registeredProviders.codeActions = provider;
        return { dispose() {} };
      },
      registerHoverProvider(_sel, provider) {
        registeredProviders.hover = provider;
        return { dispose() {} };
      },
    },
    commands: {
      registerCommand(cmd, cb) {
        registeredCommands.set(cmd, cb);
        return { dispose() {} };
      },
    },
    window: {
      activeTextEditor: undefined,
      createStatusBarItem() {
        const item = { text: "", tooltip: "", command: "", show() {}, hide() {}, dispose() {} };
        statusBarItems.push(item);
        return item;
      },
      createOutputChannel() {
        return { appendLine() {}, show() {}, dispose() {} };
      },
      async showInformationMessage() {},
      async showWarningMessage() {},
      async showErrorMessage() {},
      async showTextDocument(doc) {
        openedDocs.push(doc);
        return { document: doc };
      },
    },
    workspace: {
      workspaceFolders: [{ uri: Uri.file(SOLGUARD_ROOT), name: "solguard-studio" }],
      getConfiguration() {
        return {
          get(key, defVal) {
            if (key === "cliDir") return SOLGUARD_ROOT;
            return defVal;
          },
        };
      },
      onDidOpenTextDocument() {
        return { dispose() {} };
      },
      onDidSaveTextDocument() {
        return { dispose() {} };
      },
      onDidCloseTextDocument() {
        return { dispose() {} };
      },
      async openTextDocument(opts) {
        return opts;
      },
    },
    _state: { registeredProviders, registeredCommands, diagnosticMap, openedDocs, statusBarItems },
  };
  return vscodeMock;
}

function makeTextDocument(filePath, Uri, Position, Range) {
  const text = fs.readFileSync(filePath, "utf-8");
  const lines = text.split(/\r?\n/);
  return {
    uri: Uri.file(filePath),
    fileName: filePath,
    languageId: "rust",
    lineCount: lines.length,
    lineAt(idx) {
      const t = lines[idx] || "";
      return {
        lineNumber: idx,
        text: t,
        range: new Range(new Position(idx, 0), new Position(idx, t.length)),
      };
    },
    getText() {
      return text;
    },
  };
}

async function run() {
  const mock = createVscodeMock();
  const origLoad = Module._load;
  Module._load = function (request, parent, isMain) {
    if (request === "vscode") return mock;
    return origLoad.apply(this, arguments);
  };

  const ext = require(path.join(EXT_ROOT, "out", "extension.js"));
  const context = { subscriptions: [], extensionPath: EXT_ROOT };

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "solguard-vscode-test-"));
  const vulnPath = path.join(tmpDir, "vuln_vault.rs");
  const securePath = path.join(tmpDir, "secure_vault.rs");

  const vulnSrc = `use anchor_lang::prelude::*;
#[program]
pub mod vuln {
    use super::*;
    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        let vault = &mut ctx.accounts.vault;
        vault.balance = vault.balance - amount;
        Ok(())
    }
}
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub vault: Account<'info, VaultState>,
    pub authority: AccountInfo<'info>,
}
#[account]
pub struct VaultState { pub authority: Pubkey, pub balance: u64 }
`;

  const secureSrc = `use anchor_lang::prelude::*;
#[program]
pub mod safe_vault {
    use super::*;
    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        let vault = &mut ctx.accounts.vault;
        vault.balance = vault.balance.checked_sub(amount).ok_or(ErrorCode::Underflow)?;
        Ok(())
    }
}
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut, seeds = [b"vault", authority.key().as_ref()], bump = vault.bump, has_one = authority)]
    pub vault: Account<'info, VaultState>,
    pub authority: Signer<'info>,
}
#[account]
pub struct VaultState { pub authority: Pubkey, pub balance: u64, pub bump: u8 }
`;

  fs.writeFileSync(vulnPath, vulnSrc, "utf-8");
  fs.writeFileSync(securePath, secureSrc, "utf-8");

  // 1. Audit vulnerable Anchor program
  const vulnDoc = makeTextDocument(vulnPath, mock.Uri, mock.Position, mock.Range);
  // onLanguage:rust may activate after the first document-open event.
  mock.workspace.textDocuments = [vulnDoc];
  mock.window.activeTextEditor = { document: vulnDoc };
  const api = ext.activate(context);
  assert(mock._state.statusBarItems[0].text.includes("Auditing"), "File already open at activation was skipped");
  const deadline = Date.now() + 30000;
  while (!mock._state.diagnosticMap.has(vulnPath) && Date.now() < deadline) {
    await new Promise(resolve => setTimeout(resolve, 20));
  }
  assert(mock._state.diagnosticMap.get(vulnPath)?.some(d => d.code.value === "SOL-003"),
    "Expected Problems before any save or manual command");
  const vulnReport = await api.auditDocument(vulnDoc);
  assert(vulnReport, "Expected non-null vulnerable audit report");
  assert(vulnReport.total_findings >= 3, `Expected >= 3 findings, got ${vulnReport.total_findings}`);
  const diags = mock._state.diagnosticMap.get(vulnPath) || [];
  assert.strictEqual(diags.length, vulnReport.total_findings, "Diagnostics count must match findings");

  const ruleIds = new Set(vulnReport.findings.map((f) => f.rule_id));
  assert(ruleIds.has("SOL-001"), "Expected SOL-001 diagnostic");
  assert(ruleIds.has("SOL-002"), "Expected SOL-002 diagnostic");
  assert(ruleIds.has("SOL-003"), "Expected SOL-003 diagnostic");

  // 2. Verify CodeActionProvider generates real QuickFix WorkspaceEdit on SOL-001 line
  const sol001 = vulnReport.findings.find((f) => f.rule_id === "SOL-001");
  const line0 = sol001.line - 1;
  const actions = mock._state.registeredProviders.codeActions.provideCodeActions(
    vulnDoc,
    new mock.Range(line0, 0, line0, 40),
    { diagnostics: diags }
  );
  const quickFix = actions.find((a) => a.title.includes("Quick Fix [SOL-001]"));
  assert(quickFix && quickFix.edit && quickFix.edit.edits.length === 1, "Expected QuickFix WorkspaceEdit for SOL-001");
  assert(
    quickFix.edit.edits[0].newText.includes("Signer<'info>"),
    `Expected Signer<'info> replacement, got: ${quickFix.edit.edits[0].newText}`
  );

  // 2b. Verify CodeActionProvider & HoverProvider for SOL-003 emit Anchor's built-in ProgramError::ArithmeticOverflow
  const sol003 = vulnReport.findings.find((f) => f.rule_id === "SOL-003");
  assert(sol003, "Expected SOL-003 finding object");
  assert(
    String(sol003.fix || "").includes("anchor_lang::prelude::ProgramError::ArithmeticOverflow") &&
      !String(sol003.fix || "").includes("ErrorCode::InsufficientBalance"),
    `SOL-003 diagnostic fix text must use ProgramError::ArithmeticOverflow, got: ${sol003.fix}`
  );
  const sol003Line0 = sol003.line - 1;
  const sol003Actions = mock._state.registeredProviders.codeActions.provideCodeActions(
    vulnDoc,
    new mock.Range(sol003Line0, 0, sol003Line0, 40),
    { diagnostics: diags }
  );
  const sol003QuickFix = sol003Actions.find((a) => a.title.includes("Quick Fix [SOL-003]"));
  assert(
    sol003QuickFix && sol003QuickFix.edit && sol003QuickFix.edit.edits.length === 1,
    "Expected QuickFix WorkspaceEdit for SOL-003"
  );
  const sol003Replacement = sol003QuickFix.edit.edits[0].newText;
  assert(
    sol003Replacement.includes(".checked_sub(amount).ok_or(anchor_lang::prelude::ProgramError::ArithmeticOverflow)?;"),
    `Expected ProgramError::ArithmeticOverflow QuickFix for SOL-003, got: ${sol003Replacement}`
  );
  assert(
    !sol003Replacement.includes("ErrorCode::MathOverflow"),
    `SOL-003 QuickFix must not reference undeclared ErrorCode::MathOverflow: ${sol003Replacement}`
  );
  const sol003Hover = mock._state.registeredProviders.hover.provideHover(vulnDoc, new mock.Position(sol003Line0, 8));
  assert(
    sol003Hover && sol003Hover.contents.value.includes("anchor_lang::prelude::ProgramError::ArithmeticOverflow"),
    `Expected ProgramError::ArithmeticOverflow in SOL-003 hover, got:\n${sol003Hover && sol003Hover.contents.value}`
  );
  assert(
    !sol003Hover.contents.value.includes("ErrorCode::MathOverflow"),
    `SOL-003 hover must not reference undeclared ErrorCode::MathOverflow:\n${sol003Hover.contents.value}`
  );

  // Adjacent lines with the same rule must offer only the selected edit.
  const { SolGuardCodeActionProvider } = require("../out/codeActions");
  const adjacent = [14, 15].map(line => ({
    line, rule_id: "SOL-003",
    patch: {start_line: line, end_line: line, summary: "edit " + line, patched_lines: ["line " + line]}
  }));
  const provider = new SolGuardCodeActionProvider(new Map([[vulnPath, adjacent]]));
  const diagnostics = adjacent.map(({line}) => ({
    range: new mock.Range(line - 1, 0, line - 1, 12), code: "SOL-003"
  }));
  for (const line of [13, 14]) {
    const items = provider.provideCodeActions(vulnDoc, new mock.Range(line, 3, line, 3), {diagnostics});
    assert.strictEqual(items.length, 3, "Expected one edit, one preview and one triage");
    assert.strictEqual(items[0].edit.edits[0].range.start.line, line);
    assert.deepStrictEqual(items[0].diagnostics, [diagnostics[line - 13]]);
    for (const item of items.slice(1)) assert.strictEqual(item.command.arguments[0].line, line + 1);
  }
  assert.strictEqual(provider.provideCodeActions(vulnDoc, new mock.Range(12, 0, 12, 0), {diagnostics}).length, 0);
  assert.strictEqual(provider.provideCodeActions(vulnDoc, new mock.Range(13, 0, 14, 0), {diagnostics}).length, 3);
  assert.strictEqual(provider.provideCodeActions(vulnDoc, new mock.Range(13, 0, 14, 5), {diagnostics}).length, 6);

  // 3. Verify HoverProvider returns pinpoint Vulnerable Target, Attack-Path & unified diff Markdown
  const hover = mock._state.registeredProviders.hover.provideHover(vulnDoc, new mock.Position(line0, 8));
  assert(hover && hover.contents.value.includes("Attack Path"), "Expected Attack Path hover content");
  assert(
    hover.contents.value.includes("**Vulnerable Target:** `fn withdraw() -> Withdraw.authority`"),
    `Expected pinpoint Vulnerable Target in hover, got:\n${hover.contents.value}`
  );
  assert(hover.contents.value.includes("Signer<'info>"), "Expected Signer<'info> fix in hover");

  // 4. Verify Preview Unified Diff command opens a diff document
  const previewCmd = mock._state.registeredCommands.get("solguard.previewFixDiff");
  await previewCmd(sol001);
  assert(mock._state.openedDocs.length === 1, "Expected previewFixDiff to open virtual diff document");
  assert(mock._state.openedDocs[0].language === "diff", "Expected diff language mode");
  assert(mock._state.openedDocs[0].content.includes("Signer<'info>"), "Expected unified diff content");

  // 5. Audit hardened Anchor program -> 0 findings, 100/100 score
  const secureDoc = makeTextDocument(securePath, mock.Uri, mock.Position, mock.Range);
  const secureReport = await api.auditDocument(secureDoc);
  assert.strictEqual(secureReport.total_findings, 0, `Expected 0 findings on secure vault, got ${JSON.stringify(secureReport.findings)}`);
  assert.strictEqual(secureReport.security_score, 100, "Expected 100/100 score on secure vault");
  assert(mock._state.statusBarItems[0].text.includes("100/100"), "Expected status bar to reflect 100/100");

  // 6. Verify auto engine detects SOL-011..SOL-013 and emits real Quick-Fix WorkspaceEdits (not generic comments)
  const dupPath = path.join(tmpDir, "dup_mut.rs");
  const dupSrc = `use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct UpdatePair<'info> {
    #[account(mut, has_one = authority)]
    pub user_a: Account<'info, UserAccount>,
    #[account(mut, has_one = authority)]
    pub user_b: Account<'info, UserAccount>,
    pub authority: Signer<'info>,
}
#[account]
pub struct UserAccount { pub authority: Pubkey, pub data: u64 }
`;
  fs.writeFileSync(dupPath, dupSrc, "utf-8");
  const dupDoc = makeTextDocument(dupPath, mock.Uri, mock.Position, mock.Range);
  const dupReport = await api.auditDocument(dupDoc);
  assert(dupReport, "Expected non-null duplicate-mutable report");
  const sol011 = dupReport.findings.find((f) => f.rule_id === "SOL-011");
  assert(sol011, `Expected SOL-011 finding, got ${JSON.stringify(dupReport.findings)}`);
  const dupLine0 = sol011.line - 1;
  const dupDiags = mock._state.diagnosticMap.get(dupPath) || [];
  const dupActions = mock._state.registeredProviders.codeActions.provideCodeActions(
    dupDoc,
    new mock.Range(dupLine0, 0, dupLine0, 40),
    { diagnostics: dupDiags }
  );
  const dupQuickFix = dupActions.find((a) => a.title.includes("Quick Fix [SOL-011]"));
  assert(dupQuickFix && dupQuickFix.edit && dupQuickFix.edit.edits.length === 1, "Expected QuickFix WorkspaceEdit for SOL-011");
  assert(
    dupQuickFix.edit.edits[0].newText.includes("constraint = user_a.key() != user_b.key()"),
    `Expected real SOL-011 non-aliasing constraint QuickFix, got: ${dupQuickFix.edit.edits[0].newText}`
  );

  const sysvarPath = path.join(tmpDir, "sysvar_spoof.rs");
  const sysvarSrc = `use anchor_lang::prelude::*;
#[program]
pub mod check_rent {
    use super::*;
    pub fn check(ctx: Context<CheckRent>) -> Result<()> {
        msg!("{}", ctx.accounts.rent.key());
        Ok(())
    }
}
#[derive(Accounts)]
pub struct CheckRent<'info> {
    pub rent: AccountInfo<'info>,
}
`;
  fs.writeFileSync(sysvarPath, sysvarSrc, "utf-8");
  const sysvarDoc = makeTextDocument(sysvarPath, mock.Uri, mock.Position, mock.Range);
  const sysvarReport = await api.auditDocument(sysvarDoc);
  const sol013 = sysvarReport && sysvarReport.findings.find((f) => f.rule_id === "SOL-013");
  assert(sol013, `Expected SOL-013 finding, got ${JSON.stringify(sysvarReport && sysvarReport.findings)}`);
  const svLine0 = sol013.line - 1;
  const svDiags = mock._state.diagnosticMap.get(sysvarPath) || [];
  const svActions = mock._state.registeredProviders.codeActions.provideCodeActions(
    sysvarDoc,
    new mock.Range(svLine0, 0, svLine0, 40),
    { diagnostics: svDiags }
  );
  const svQuickFix = svActions.find((a) => a.title.includes("Quick Fix [SOL-013]"));
  assert(svQuickFix && svQuickFix.edit && svQuickFix.edit.edits.length === 1, "Expected QuickFix WorkspaceEdit for SOL-013");
  assert(
    svQuickFix.edit.edits[0].newText.includes("Sysvar<'info, Rent>"),
    `Expected real SOL-013 Sysvar<'info, Rent> QuickFix, got: ${svQuickFix.edit.edits[0].newText}`
  );

  // 7. Verify explicit 'rust-syn' engine alias works cleanly (parity with CLI/API/pre-commit)
  const scannerMod = require(path.join(EXT_ROOT, "out", "scanner.js"));
  const rustSynReport = await scannerMod.runSolGuardScan(dupPath, "python3", SOLGUARD_ROOT, "rust-syn");
  assert(
    String(rustSynReport.engine || "").includes("rust"),
    `Expected rust-syn engine identifier, got: ${rustSynReport.engine}`
  );
  assert(
    rustSynReport.findings.some((f) => f.rule_id === "SOL-011"),
    "Expected SOL-011 under explicit rust-syn engine"
  );

  // 8. Verify unsaved (isDirty) editor buffer audits in-memory text without requiring save-to-disk
  const dirtyFixedLines = secureSrc.split(/\r?\n/);
  const dirtyDoc = {
    uri: mock.Uri.file(vulnPath), // Disk file is still vulnerable!
    fileName: vulnPath,
    languageId: "rust",
    isDirty: true,
    lineCount: dirtyFixedLines.length,
    lineAt(idx) {
      const t = dirtyFixedLines[idx] || "";
      return {
        lineNumber: idx,
        text: t,
        range: new mock.Range(new mock.Position(idx, 0), new mock.Position(idx, t.length)),
      };
    },
    getText() {
      return secureSrc;
    },
  };
  const dirtyReport = await api.auditDocument(dirtyDoc);
  assert(dirtyReport, "Expected non-null dirty-buffer audit report");
  assert.strictEqual(
    dirtyReport.total_findings,
    0,
    `Expected 0 findings when unsaved buffer fixes disk vulns, got ${JSON.stringify(dirtyReport.findings)}`
  );
  assert.strictEqual(dirtyReport.security_score, 100, "Expected 100/100 score on dirty fixed buffer");

  // 9. Verify pure-Python fallback also attaches pinpoint Vulnerable Target on hover/patch and SOL-003 parity
  const pyReport = await scannerMod.runSolGuardScan(vulnPath, "python3", SOLGUARD_ROOT, "python");
  assert.strictEqual(pyReport.engine, "python-stdlib", `Expected python-stdlib engine, got ${pyReport.engine}`);
  const pySol001 = pyReport.findings.find((f) => f.rule_id === "SOL-001");
  assert(
    pySol001 && pySol001.patch && pySol001.patch.attack_path.target_label === "fn withdraw() -> Withdraw.authority",
    `Expected pinpoint Python attack_path target_label, got ${JSON.stringify(pySol001 && pySol001.patch && pySol001.patch.attack_path)}`
  );
  const pySol003 = pyReport.findings.find((f) => f.rule_id === "SOL-003");
  assert(
    pySol003 &&
      String(pySol003.fix || "").includes("anchor_lang::prelude::ProgramError::ArithmeticOverflow") &&
      !String(pySol003.fix || "").includes("ErrorCode::InsufficientBalance") &&
      pySol003.patch &&
      pySol003.patch.patched_lines[0].includes("anchor_lang::prelude::ProgramError::ArithmeticOverflow") &&
      !pySol003.patch.patched_lines[0].includes("ErrorCode::MathOverflow"),
    `Expected Python SOL-003 patch/fix parity with ProgramError::ArithmeticOverflow, got ${JSON.stringify(pySol003)}`
  );

  // 10. Verify SOL-002 Quick Fix never invents an unbound authority field (host #B3)
  const closeVaultNoSignerSrc = `use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct CloseVault<'info> {
    #[account(mut)]
    pub vault: Account<'info, VaultState>,
    #[account(mut)]
    pub destination: UncheckedAccount<'info>,
}
#[account]
pub struct VaultState { pub authority: Pubkey, pub balance: u64 }
`;
  const closeVaultNoAuthKeySrc = closeVaultNoSignerSrc.replace("pub authority: Pubkey", "pub manager: Pubkey");
  const withdrawWithSignerSrc = `use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub vault: Account<'info, VaultState>,
    pub authority: Signer<'info>,
}
#[account]
pub struct VaultState { pub authority: Pubkey, pub balance: u64 }
`;
  const closeVaultPath = path.join(tmpDir, "close_vault_sol002.rs");
  const closeNoKeyPath = path.join(tmpDir, "close_vault_no_key.rs");
  const withdrawSignerPath = path.join(tmpDir, "withdraw_signer.rs");
  fs.writeFileSync(closeVaultPath, closeVaultNoSignerSrc, "utf-8");
  fs.writeFileSync(closeNoKeyPath, closeVaultNoAuthKeySrc, "utf-8");
  fs.writeFileSync(withdrawSignerPath, withdrawWithSignerSrc, "utf-8");

  for (const engineChoice of ["python", "rust-syn"]) {
    // 10a. CloseVault missing authority field, VaultState has authority: Pubkey -> adds signer + has_one, NOT preferred
    const cvRep = await scannerMod.runSolGuardScan(closeVaultPath, "python3", SOLGUARD_ROOT, engineChoice);
    const cvSol002 = cvRep.findings.find((f) => f.rule_id === "SOL-002");
    assert(cvSol002, `Expected SOL-002 on CloseVault.vault (${engineChoice})`);
    const cvDoc = makeTextDocument(closeVaultPath, mock.Uri, mock.Position, mock.Range);
    const cvLine0 = cvSol002.line - 1;
    const cvProv = new SolGuardCodeActionProvider(new Map([[closeVaultPath, cvRep.findings]]));
    const cvDiag = { range: new mock.Range(cvLine0, 0, cvLine0, 40), code: { value: "SOL-002" } };
    const cvActions = cvProv.provideCodeActions(cvDoc, new mock.Range(cvLine0, 0, cvLine0, 20), { diagnostics: [cvDiag] });
    const cvQf = cvActions.find((a) => a.title.includes("Quick Fix [SOL-002]"));
    assert(cvQf && cvQf.edit && cvQf.edit.edits.length === 1, `Expected SOL-002 Quick Fix for CloseVault (${engineChoice})`);
    assert.strictEqual(cvQf.isPreferred, false, `Adding a new signer must not be marked preferred (${engineChoice})`);
    assert(
      cvQf.edit.edits[0].newText.includes("pub authority: Signer<'info>,") &&
        cvQf.edit.edits[0].newText.includes("#[account(mut, has_one = authority)]"),
      `Expected CloseVault SOL-002 Quick Fix to add signer + has_one (${engineChoice}), got: ${cvQf.edit.edits[0].newText}`
    );

    // 10b. VaultState lacks authority: Pubkey -> NO broken auto Quick Fix offered
    const nkRep = await scannerMod.runSolGuardScan(closeNoKeyPath, "python3", SOLGUARD_ROOT, engineChoice);
    const nkSol002 = nkRep.findings.find((f) => f.rule_id === "SOL-002");
    assert(nkSol002, `Expected SOL-002 on CloseVault without authority key (${engineChoice})`);
    const nkDoc = makeTextDocument(closeNoKeyPath, mock.Uri, mock.Position, mock.Range);
    const nkLine0 = nkSol002.line - 1;
    const nkProv = new SolGuardCodeActionProvider(new Map([[closeNoKeyPath, nkRep.findings]]));
    const nkDiag = { range: new mock.Range(nkLine0, 0, nkLine0, 40), code: { value: "SOL-002" } };
    const nkActions = nkProv.provideCodeActions(nkDoc, new mock.Range(nkLine0, 0, nkLine0, 20), { diagnostics: [nkDiag] });
    assert(
      !nkActions.some((a) => a.title.includes("Quick Fix [SOL-002]")),
      `Must not emit broken Quick Fix when state lacks authority: Pubkey (${engineChoice})`
    );

    // 10c. Existing Signer<'info> in struct -> preferred Quick Fix adding only has_one = authority
    const wsRep = await scannerMod.runSolGuardScan(withdrawSignerPath, "python3", SOLGUARD_ROOT, engineChoice);
    const wsSol002 = wsRep.findings.find((f) => f.rule_id === "SOL-002");
    assert(wsSol002, `Expected SOL-002 on Withdraw with existing Signer (${engineChoice})`);
    const wsDoc = makeTextDocument(withdrawSignerPath, mock.Uri, mock.Position, mock.Range);
    const wsLine0 = wsSol002.line - 1;
    const wsProv = new SolGuardCodeActionProvider(new Map([[withdrawSignerPath, wsRep.findings]]));
    const wsDiag = { range: new mock.Range(wsLine0, 0, wsLine0, 40), code: { value: "SOL-002" } };
    const wsActions = wsProv.provideCodeActions(wsDoc, new mock.Range(wsLine0, 0, wsLine0, 20), { diagnostics: [wsDiag] });
    const wsQf = wsActions.find((a) => a.title.includes("Quick Fix [SOL-002]"));
    assert(wsQf && wsQf.edit && wsQf.edit.edits.length === 1, `Expected SOL-002 Quick Fix with existing Signer (${engineChoice})`);
    assert.strictEqual(wsQf.isPreferred, true, `Existing Signer<'info> binding should remain preferred (${engineChoice})`);
    assert(
      wsQf.edit.edits[0].newText.includes("has_one = authority") &&
        !wsQf.edit.edits[0].newText.includes("pub authority: Signer"),
      `Must not duplicate existing Signer field (${engineChoice}), got: ${wsQf.edit.edits[0].newText}`
    );
  }

  mock.workspace.getConfiguration = () => ({
    get: (key, defaultValue) => key === "auditOnSave" ? false : defaultValue,
  });
  const disabled = ext.activate({ subscriptions: [], extensionPath: EXT_ROOT });
  assert(mock._state.statusBarItems.at(-1).text.includes("Ready"), "Disabled startup audit must stay idle");
  assert.strictEqual(disabled.findingsStore.size, 0);
  fs.rmSync(tmpDir, { recursive: true, force: true });
  console.log(
    `VSCODE_EXTENSION_TEST PASS: engine=${vulnReport.engine || "unknown"} rust_syn=${rustSynReport.engine} vuln_findings=${vulnReport.total_findings} rules=[${[...ruleIds].join(",")}] quickfix=OK(SOL-001,SOL-002,SOL-003,SOL-011,SOL-013) startup_scan=OK hover_target=OK dirty_buffer=OK diff_preview=OK secure=100/100`
  );
}

run().catch((err) => {
  console.error("VSCODE_EXTENSION_TEST FAIL:", err);
  process.exit(1);
});
