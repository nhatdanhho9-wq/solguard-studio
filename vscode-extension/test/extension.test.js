"use strict";

const assert = require("assert");
const fs = require("fs");
const http = require("http");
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
  const openedPanels = [];
  const infoMessages = [];
  const warningMessages = [];
  const warningPrompts = [];
  const statusBarItems = [];
  const saveListeners = [];
  const closeListeners = [];
  let nextWarningChoice = undefined;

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
    ViewColumn: { Active: -1, Beside: -2, One: 1, Two: 2, Three: 3 },
    ConfigurationTarget: { Global: 1, Workspace: 2, WorkspaceFolder: 3 },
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
      async showInformationMessage(msg) {
        infoMessages.push(msg);
      },
      async showWarningMessage(msg, ...rest) {
        warningMessages.push(msg);
        let options = undefined;
        let items = rest;
        if (rest.length > 0 && typeof rest[0] === "object" && rest[0] !== null) {
          options = rest[0];
          items = rest.slice(1);
        }
        warningPrompts.push({ message: msg, options, items });
        if (typeof nextWarningChoice === "function") {
          return nextWarningChoice({ message: msg, options, items });
        }
        if (nextWarningChoice !== undefined) {
          return nextWarningChoice;
        }
        return undefined;
      },
      async showErrorMessage() {},
      async showTextDocument(doc) {
        openedDocs.push(doc);
        return { document: doc };
      },
      createWebviewPanel(viewType, title, showOptions, options) {
        const panel = {
          viewType,
          title,
          showOptions,
          options,
          webview: { html: "" },
          reveal() {},
          dispose() {},
        };
        openedPanels.push(panel);
        return panel;
      },
      async showQuickPick(items) {
        return items[0];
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
      onDidSaveTextDocument(cb) {
        saveListeners.push(cb);
        return { dispose() {} };
      },
      onDidCloseTextDocument(cb) {
        closeListeners.push(cb);
        return { dispose() {} };
      },
      async openTextDocument(opts) {
        return opts;
      },
    },
    _state: {
      registeredProviders,
      registeredCommands,
      diagnosticMap,
      openedDocs,
      openedPanels,
      infoMessages,
      warningMessages,
      warningPrompts,
      statusBarItems,
      saveListeners,
      closeListeners,
      setWarningChoice(choice) {
        nextWarningChoice = choice;
      },
    },
  };
  return vscodeMock;
}

function makeTextDocument(filePath, Uri, Position, Range, overrides = {}) {
  const text = typeof overrides.text === "string" ? overrides.text : fs.readFileSync(filePath, "utf-8");
  const lines = text.split(/\r?\n/);
  return {
    uri: Uri.file(filePath),
    fileName: filePath,
    languageId: "rust",
    version: overrides.version !== undefined ? overrides.version : 1,
    isDirty: Boolean(overrides.isDirty),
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
  const vulnLines = vulnSrc.split(/\r?\n/);
  const adjacent = [14, 15].map(line => ({
    line, rule_id: "SOL-003",
    patch: {
      start_line: line,
      end_line: line,
      summary: "edit " + line,
      original_lines: [vulnLines[line - 1] || ""],
      patched_lines: ["line " + line],
    }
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

  // 11. Verify GPU AI Triage separates prose guidance from compilable Rust blocks & renders WebviewPanel cleanly
  const liveProseFix =
    "Use `.checked_sub(amount).ok_or(anchor_lang::prelude::ProgramError::ArithmeticOverflow)?` and set `overflow-checks = true` in `Cargo.toml`.";
  const sampleLivePayload = {
    ok: true,
    triage_verdict: "TRUE_POSITIVE",
    confidence: 0.9,
    model: "Qwen/Qwen2.5-Coder-3B-Instruct",
    latency_ms: 8752.6,
    cost_usd: 0.0,
    deterministic_engine_untouched: true,
    gpu: { gpu_name: "NVIDIA GeForce RTX 3060" },
    risk_summary: "Unchecked arithmetic on `balance` can underflow to `u64::MAX`.",
    exploit_path_steps: [
      "Attacker calls withdraw with `amount > vault.balance`.",
      "Underflow wraps `vault.balance` to `u64::MAX`.",
    ],
    recommended_rust_fix: liveProseFix,
    fix_explanation: "Checked subtraction halts on underflow instead of wrapping.",
    disclaimer: "Opt-in local RTX 3060 AI explanation layer ($0 API cost). Core SolGuard findings remain 100% deterministic.",
  };

  assert.strictEqual(ext.isCompilableRustSnippet(liveProseFix), false, "English prose with backticks must fail Rust check");
  assert.strictEqual(
    ext.isCompilableRustSnippet("vault.balance = vault.balance.checked_sub(amount).ok_or(anchor_lang::prelude::ProgramError::ArithmeticOverflow)?;"),
    true,
    "Compilable Anchor checked_sub statement must pass Rust check"
  );
  assert.strictEqual(
    ext.isCompilableRustSnippet("use anchor_lang::prelude::*;"),
    true,
    "Valid Rust use path must pass Rust check"
  );

  const extracted = ext.extractCompilableRustFix(liveProseFix, sol003);
  assert.strictEqual(extracted.aiGuidance, liveProseFix, "Prose guidance must be preserved verbatim outside ```rust");
  assert(extracted.rustCode && !extracted.rustCode.includes("`"), "Extracted Rust block must contain zero backticks");
  assert(
    extracted.rustCode.startsWith("vault.balance = vault.balance.checked_sub(amount)"),
    `Expected dedented compilable Rust patch, got: ${extracted.rustCode}`
  );

  const bogusFence = ext.extractCompilableRustFix("```rust\n" + liveProseFix + "\n```", sol003);
  assert(bogusFence.rustCode && !bogusFence.rustCode.includes("Use `"), "Bogus prose inside fenced block must fall back to verified patch");
  assert(bogusFence.aiGuidance && !bogusFence.aiGuidance.includes("```"), "Cleaned guidance must not contain raw code fences");

  const noPatchFinding = { ...sol003, patch: undefined };
  const proseOnly = ext.extractCompilableRustFix(liveProseFix, noPatchFinding);
  assert.strictEqual(proseOnly.rustCode, null, "Must never emit fake ```rust block when only prose exists");

  const mdOut = ext.formatGpuTriageMarkdown(sol003, sampleLivePayload);
  const rustFenceMatch = mdOut.match(/```rust\n([\s\S]*?)\n```/);
  assert(rustFenceMatch, "Expected ```rust block in GPU triage Markdown");
  assert(!rustFenceMatch[1].includes("`"), "```rust fence must never contain backticks");
  assert(!rustFenceMatch[1].startsWith("Use "), "```rust fence must never start with English prose");
  assert(mdOut.includes("## AI Fix Guidance\n" + liveProseFix), "Expected live AI prose under ## AI Fix Guidance");

  const htmlOut = ext.renderGpuTriageHtml(sol003, {
    ...sampleLivePayload,
    risk_summary: "Unchecked `<script>alert(1)</script>` on `balance`.",
  });
  assert(!htmlOut.includes("<script>alert(1)</script>"), "Webview HTML must escape XSS tags");
  assert(htmlOut.includes("<code>balance</code>"), "Webview HTML must render inline code cleanly without raw backticks");
  assert(htmlOut.includes('<pre class="rust-code" data-lang="rust"><code>vault.balance = vault.balance.checked_sub(amount)'), "Webview HTML must render dedented Rust code block");
  assert(!htmlOut.includes("Untitled-"), "Webview HTML must not mention Untitled raw buffer");

  // 12. Verify requestGpuTriage strict HTTP/JSON validation + WebviewPanel + friendly offline toast
  let mockMode = "ok";
  let lastReqPath = "";
  let lastReqBody = null;
  const gpuServer = http.createServer((req, res) => {
    let chunks = "";
    req.on("data", (d) => (chunks += d));
    req.on("end", () => {
      lastReqPath = req.url || "";
      lastReqBody = JSON.parse(chunks || "{}");
      if (mockMode === "404") {
        res.writeHead(404, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ detail: "Not Found" }));
      } else if (mockMode === "partial") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, triage_verdict: "TRUE_POSITIVE", model: "local-gpu" }));
      } else if (mockMode === "ok_false") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: false, error: "GPU busy" }));
      } else {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(sampleLivePayload));
      }
    });
  });
  await new Promise((resolve) => gpuServer.listen(0, "127.0.0.1", resolve));
  const gpuPort = gpuServer.address().port;
  try {
    mockMode = "404";
    await assert.rejects(() => scannerMod.requestGpuTriage(`http://127.0.0.1:${gpuPort}`, sol003, "ctx"), /HTTP 404/);
    mockMode = "partial";
    await assert.rejects(() => scannerMod.requestGpuTriage(`http://127.0.0.1:${gpuPort}`, sol003, "ctx"), /Incomplete GPU triage/);
    mockMode = "ok_false";
    await assert.rejects(() => scannerMod.requestGpuTriage(`http://127.0.0.1:${gpuPort}`, sol003, "ctx"), /GPU busy/);

    mockMode = "ok";
    const directRes = await scannerMod.requestGpuTriage(`http://127.0.0.1:${gpuPort}`, sol003, "ctx");
    assert.strictEqual(lastReqPath, "/triage");
    assert.strictEqual(lastReqBody.rule_id, "SOL-003");
    assert.strictEqual(directRes.triage_verdict, "TRUE_POSITIVE");

    const proxyRes = await scannerMod.requestGpuTriage(
      `http://127.0.0.1:${gpuPort}/api/gpu-triage`,
      sol003,
      "ctx",
      vulnSrc
    );
    assert.strictEqual(lastReqPath, "/api/gpu-triage");
    assert.strictEqual(lastReqBody.finding.rule_id, "SOL-003");
    assert.strictEqual(lastReqBody.source, vulnSrc);
    assert.strictEqual(proxyRes.triage_verdict, "TRUE_POSITIVE");

    // Invoke real command handler against mock GPU server -> requires pre-send consent modal first
    const origGetCfg = mock.workspace.getConfiguration;
    let activeGpuUrl = `http://127.0.0.1:${gpuPort}`;
    mock.workspace.getConfiguration = () => ({
      get(key, defVal) {
        if (key === "cliDir") return SOLGUARD_ROOT;
        if (key === "gpuTriageUrl") return activeGpuUrl;
        return defVal;
      },
    });
    const triageCmd = mock._state.registeredCommands.get("solguard.aiTriageFinding");

    // Re-audit vulnDoc first so active snapshot matches sol003's session before testing fresh GPU triage modal
    const freshGpuAudit = await api.auditDocument(vulnDoc);
    const freshSol003 = (api.findingsStore.get(vulnPath) || []).find((f) => f.rule_id === "SOL-003");
    assert(freshGpuAudit && freshSol003 && typeof freshSol003.scan_seq === "number", "Expected session-tagged SOL-003 finding");

    // 12a. Cancel pre-send confirmation modal -> ZERO HTTP requests sent, ZERO panels opened
    let gpuReqCount = 0;
    const origEmit = gpuServer.emit.bind(gpuServer);
    gpuServer.on("request", () => {
      gpuReqCount += 1;
    });
    mock._state.warningPrompts.length = 0;
    mock._state.setWarningChoice(undefined);
    await triageCmd(freshSol003, vulnPath, freshSol003.scan_seq);
    assert.strictEqual(gpuReqCount, 0, "Cancelling pre-send GPU modal must send 0 HTTP requests");
    assert.strictEqual(mock._state.openedPanels.length, 0, "Cancelling pre-send GPU modal must not open panel");
    assert.strictEqual(mock._state.warningPrompts.length, 1, "Expected pre-send disclosure modal");
    assert.strictEqual(mock._state.warningPrompts[0].options?.modal, true, "Disclosure must be modal");
    assert(
      mock._state.warningPrompts[0].message.includes(`http://127.0.0.1:${gpuPort}/triage`) &&
        mock._state.warningPrompts[0].message.includes("nearby source lines"),
      `Expected destination + nearby lines scope in modal, got: ${mock._state.warningPrompts[0].message}`
    );

    // 12b. Confirm pre-send modal on local direct /triage -> opens Local GPU WebviewPanel
    mock._state.setWarningChoice(({ items }) => items[0]);
    await triageCmd(freshSol003, vulnPath, freshSol003.scan_seq);
    assert.strictEqual(gpuReqCount, 1, "Confirming pre-send modal must send exactly 1 HTTP request");
    assert.strictEqual(mock._state.openedPanels.length, 1, "Expected GPU triage to open rendered WebviewPanel");
    assert.strictEqual(mock._state.openedPanels[0].title, "SolGuard Local GPU Triage — SOL-003");
    assert(mock._state.openedPanels[0].webview.html.includes("Recommended Anchor Rust Fix"));
    assert(mock._state.openedPanels[0].webview.html.includes("AI Fix Guidance"));
    assert(mock._state.openedPanels[0].webview.html.includes("Nearby lines (±12)"));
    assert.strictEqual(lastReqBody.source, undefined, "Direct /triage must not receive full source");

    // 12c. Studio proxy /api/gpu-triage discloses full audited file & never labels panel "Local GPU"
    activeGpuUrl = `http://127.0.0.1:${gpuPort}/api/gpu-triage`;
    mock._state.warningPrompts.length = 0;
    await api.auditDocument(vulnDoc);
    const proxySol003 = (api.findingsStore.get(vulnPath) || []).find((f) => f.rule_id === "SOL-003");
    assert(proxySol003 && typeof proxySol003.scan_seq === "number", "Expected fresh scan_seq for proxy test");
    // Simulate unpublished edit after audit: triage must still send the audited snapshot, not edited text!
    const postAuditEditedDoc = makeTextDocument(vulnPath, mock.Uri, mock.Position, mock.Range, {
      version: 2,
      isDirty: true,
      text: vulnSrc + "\n// SECRET_UNSAVED_POST_AUDIT_EDIT\n",
    });
    mock.workspace.textDocuments = [postAuditEditedDoc];
    mock.window.activeTextEditor = { document: postAuditEditedDoc };
    await triageCmd(proxySol003, vulnPath, proxySol003.scan_seq);
    assert.strictEqual(mock._state.warningPrompts.length, 1);
    assert(
      mock._state.warningPrompts[0].message.includes(`http://127.0.0.1:${gpuPort}/api/gpu-triage`) &&
        mock._state.warningPrompts[0].message.includes("full audited source file"),
      `Expected Studio proxy URL + full file disclosure, got: ${mock._state.warningPrompts[0].message}`
    );
    assert(
      mock._state.warningPrompts[0].options.detail.includes("Unsaved editor edits are excluded"),
      `Expected unsaved-edits exclusion note in detail: ${mock._state.warningPrompts[0].options.detail}`
    );
    assert.strictEqual(lastReqPath, "/api/gpu-triage");
    assert.strictEqual(lastReqBody.source, vulnSrc, "Must send audited snapshot, never unpublished edits");
    assert(!String(lastReqBody.source).includes("SECRET_UNSAVED_POST_AUDIT_EDIT"));
    const serverPanel = mock._state.openedPanels[1];
    assert.strictEqual(serverPanel.title, "SolGuard Server GPU Triage — SOL-003");
    assert(serverPanel.webview.html.includes("SolGuard Server GPU AI Triage — SOL-003"));
    assert(serverPanel.webview.html.includes("Full audited file"));
    assert(
      !serverPanel.webview.html.includes("Local GPU") && !serverPanel.webview.html.includes("local RTX 3060"),
      "Studio /api/gpu-triage WebviewPanel must never claim Local GPU or local RTX 3060"
    );

    // 12d. Remote HTTPS Studio URL classification, CodeAction label, HTML/Markdown, and offline toast
    const remoteStudioUrl = "https://solguard.dtmino.com/api/gpu-triage";
    const remoteTarget = scannerMod.describeGpuTriageTarget(remoteStudioUrl);
    assert.strictEqual(remoteTarget.isRemote, true);
    assert.strictEqual(remoteTarget.isStudioProxy, true);
    assert.strictEqual(remoteTarget.scopeCode, "full_file");
    assert.strictEqual(remoteTarget.requestUrl, remoteStudioUrl);
    assert.strictEqual(scannerMod.describeGpuTriageTarget("http://127.0.0.1.evil.example/api/gpu-triage").isRemote, true);
    assert.strictEqual(scannerMod.describeGpuTriageTarget("file:///etc/passwd").valid, false);
    assert.strictEqual(scannerMod.describeGpuTriageTarget("http://localhost:8100/triage").requestUrl, "http://localhost:8100/triage");

    activeGpuUrl = remoteStudioUrl;
    const remoteActions = mock._state.registeredProviders.codeActions.provideCodeActions(
      vulnDoc,
      new mock.Range(sol003Line0, 0, sol003Line0, 40),
      { diagnostics: diags }
    );
    const remoteAiAction = remoteActions.find((a) => a.command?.command === "solguard.aiTriageFinding");
    assert(remoteAiAction, "Expected GPU triage CodeAction");
    assert(
      remoteAiAction.title.includes("Remote Server GPU AI Triage") &&
        remoteAiAction.title.includes("solguard.dtmino.com") &&
        remoteAiAction.title.includes("full file") &&
        !remoteAiAction.title.includes("Local GPU"),
      `Remote CodeAction must disclose destination and scope without Local GPU: ${remoteAiAction.title}`
    );

    const remoteHtml = ext.renderGpuTriageHtml(sol003, sampleLivePayload, remoteStudioUrl);
    assert(remoteHtml.includes("SolGuard Remote Server GPU AI Triage — SOL-003"));
    assert(remoteHtml.includes("solguard.dtmino.com/api/gpu-triage"));
    assert(remoteHtml.includes("Full audited file"));
    assert(!remoteHtml.includes("Local GPU") && !remoteHtml.includes("local RTX 3060"));

    const remoteMd = ext.formatGpuTriageMarkdown(sol003, sampleLivePayload, remoteStudioUrl);
    assert(remoteMd.includes("# SolGuard Remote Server GPU AI Triage — SOL-003"));
    assert(remoteMd.includes("https://solguard.dtmino.com/api/gpu-triage"));
    assert(!remoteMd.includes("Local GPU") && !remoteMd.includes("local RTX 3060"));

    const remoteOffline = ext.formatGpuOfflineMessage(remoteStudioUrl, new Error("connect ECONNREFUSED"));
    assert(remoteOffline.includes("SolGuard Remote GPU Triage unavailable at https://solguard.dtmino.com/api/gpu-triage"));
    assert(!remoteOffline.includes("Local GPU"));

    // Friendly offline toast for local direct endpoint (no raw ECONNREFUSED leaked)
    const offlineMsg = ext.formatGpuOfflineMessage("http://127.0.0.1:8100", new Error("connect ECONNREFUSED 127.0.0.1:8100"));
    assert(offlineMsg.includes("SolGuard Local GPU Triage unavailable"), offlineMsg);
    assert(offlineMsg.includes("service is offline"), offlineMsg);
    assert(offlineMsg.includes("Deterministic diagnostics remain active."), offlineMsg);
    assert(!offlineMsg.includes("ECONNREFUSED"), `Offline toast must hide raw ECONNREFUSED: ${offlineMsg}`);

    mock._state.setWarningChoice(undefined);
    mock.workspace.getConfiguration = origGetCfg;
    mock.workspace.textDocuments = [vulnDoc];
    mock.window.activeTextEditor = { document: vulnDoc };
    assert(typeof origEmit === "function");
  } finally {
    await new Promise((resolve) => gpuServer.close(resolve));
  }

  // 12e. Verify #B8: unsaved edits, line shifts, version drift, and missing original_lines disable stale Quick Fixes
  await api.auditDocument(vulnDoc);
  const freshActions = mock._state.registeredProviders.codeActions.provideCodeActions(
    vulnDoc,
    new mock.Range(sol003Line0, 0, sol003Line0, 40),
    { diagnostics: diags }
  );
  const freshQf = freshActions.find((a) => a.title.includes("Quick Fix [SOL-003]"));
  assert(freshQf && freshQf.edit && !freshQf.disabled, "Fresh audited document must enable Quick Fix");

  // Case A: in-place unsaved edit on the vulnerable line
  const editedLineSrc = vulnSrc.replace("vault.balance = vault.balance - amount;", "vault.balance = vault.balance.saturating_sub(amount);");
  const editedLineDoc = makeTextDocument(vulnPath, mock.Uri, mock.Position, mock.Range, {
    version: 2,
    isDirty: true,
    text: editedLineSrc,
  });
  const staleLineActions = mock._state.registeredProviders.codeActions.provideCodeActions(
    editedLineDoc,
    new mock.Range(sol003Line0, 0, sol003Line0, 40),
    { diagnostics: diags }
  );
  const staleLineQf = staleLineActions.find((a) => a.title.includes("Quick Fix [SOL-003]"));
  assert(staleLineQf && staleLineQf.disabled && !staleLineQf.edit, "Edited line must disable Quick Fix and omit WorkspaceEdit");
  assert(
    staleLineActions.some((a) => a.command?.command === "solguard.auditActiveFile"),
    "Stale Quick Fix menu must offer Re-audit Active Anchor File"
  );
  const staleHover = mock._state.registeredProviders.hover.provideHover(editedLineDoc, new mock.Position(sol003Line0, 8));
  assert(staleHover && staleHover.contents.value.includes("Stale audit"), "Hover must warn when document has unsaved edits");

  // Case B: inserting lines above shifts line numbers -> even without stateStore, original_lines check blocks overwrite
  const shiftedDoc = makeTextDocument(vulnPath, mock.Uri, mock.Position, mock.Range, {
    version: 2,
    isDirty: true,
    text: "// inserted 1\n// inserted 2\n" + vulnSrc,
  });
  const statelessProvider = new SolGuardCodeActionProvider(new Map([[vulnPath, vulnReport.findings]]));
  const shiftedActions = statelessProvider.provideCodeActions(
    shiftedDoc,
    new mock.Range(sol003Line0, 0, sol003Line0, 40),
    { diagnostics: diags }
  );
  const shiftedQf = shiftedActions.find((a) => a.title.includes("Quick Fix [SOL-003]"));
  assert(shiftedQf && shiftedQf.disabled && !shiftedQf.edit, "Shifted lines must disable Quick Fix even without stateStore");

  // Case C: edit elsewhere in the file (leaving SOL-003 line intact) -> version/text snapshot disables Quick Fix
  const elsewhereDoc = makeTextDocument(vulnPath, mock.Uri, mock.Position, mock.Range, {
    version: 2,
    isDirty: true,
    text: vulnSrc.replace("pub authority: Pubkey", "pub owner: Pubkey"),
  });
  const elsewhereActions = mock._state.registeredProviders.codeActions.provideCodeActions(
    elsewhereDoc,
    new mock.Range(sol003Line0, 0, sol003Line0, 40),
    { diagnostics: diags }
  );
  const elsewhereQf = elsewhereActions.find((a) => a.title.includes("Quick Fix [SOL-003]"));
  assert(elsewhereQf && elsewhereQf.disabled && !elsewhereQf.edit, "Any unsaved file edit must disable stale Quick Fixes");

  // Case D: patch missing original_lines must fail closed
  const noOrigFinding = {
    ...sol003,
    patch: { ...sol003.patch, original_lines: undefined },
  };
  const noOrigProvider = new SolGuardCodeActionProvider(new Map([[vulnPath, [noOrigFinding]]]));
  const noOrigActions = noOrigProvider.provideCodeActions(
    vulnDoc,
    new mock.Range(sol003Line0, 0, sol003Line0, 40),
    { diagnostics: diags }
  );
  const noOrigQf = noOrigActions.find((a) => a.title.includes("Quick Fix [SOL-003]"));
  assert(noOrigQf && noOrigQf.disabled && !noOrigQf.edit, "Patch missing original_lines must fail closed");

  // Case E: re-auditing a dirty buffer refreshes Quick Fix for that exact version, then next edit disables again
  const dirtyStillVulnDoc = makeTextDocument(vulnPath, mock.Uri, mock.Position, mock.Range, {
    version: 3,
    isDirty: true,
    text: "// comment at top\n" + vulnSrc,
  });
  const dirtyReaudit = await api.auditDocument(dirtyStillVulnDoc);
  const shiftedSol003 = dirtyReaudit.findings.find((f) => f.rule_id === "SOL-003");
  assert.strictEqual(shiftedSol003.line, sol003.line + 1, "Dirty re-audit must compute shifted line number");
  const refreshedActions = mock._state.registeredProviders.codeActions.provideCodeActions(
    dirtyStillVulnDoc,
    new mock.Range(shiftedSol003.line - 1, 0, shiftedSol003.line - 1, 40),
    { diagnostics: mock._state.diagnosticMap.get(vulnPath) || [] }
  );
  const refreshedQf = refreshedActions.find((a) => a.title.includes("Quick Fix [SOL-003]"));
  assert(refreshedQf && refreshedQf.edit && !refreshedQf.disabled, "Re-audited dirty buffer must re-enable Quick Fix at updated line");
  assert.strictEqual(refreshedQf.edit.edits[0].range.start.line, shiftedSol003.line - 1);

  // 12f. Verify #B13 status bar parity: sol003_suppressed > 0 must NEVER display "Clean"
  const ovfWs = path.join(tmpDir, "ovf-ws");
  const ovfSrcDir = path.join(ovfWs, "programs", "vault", "src");
  fs.mkdirSync(ovfSrcDir, { recursive: true });
  fs.writeFileSync(
    path.join(ovfWs, "Cargo.toml"),
    '[workspace]\nmembers = ["programs/*"]\n\n[profile.release]\noverflow-checks = true\n',
    "utf-8"
  );
  const ovfFile = path.join(ovfSrcDir, "lib.rs");
  fs.writeFileSync(
    ovfFile,
    `use anchor_lang::prelude::*;
#[program]
pub mod safe_ovf {
    use super::*;
    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        ctx.accounts.vault.balance -= amount;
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
`,
    "utf-8"
  );
  const ovfDoc = makeTextDocument(ovfFile, mock.Uri, mock.Position, mock.Range);
  const ovfReport = await api.auditDocument(ovfDoc);
  assert(ovfReport, "Expected non-null overflow-checks audit report");
  assert.strictEqual(ovfReport.total_findings, 0, `Expected 0 active findings under overflow-checks=true, got ${JSON.stringify(ovfReport.findings)}`);
  assert(Number(ovfReport.sol003_suppressed || 0) >= 1, `Expected sol003_suppressed >= 1, got ${JSON.stringify(ovfReport)}`);
  const ovfStatus = mock._state.statusBarItems[0].text;
  assert(
    !ovfStatus.includes("Clean") &&
      !ovfStatus.includes("incomplete scan") &&
      ovfStatus.includes("SOL-003 suppressed") &&
      ovfStatus.includes("Review"),
    `Status bar must show Review · SOL-003 suppressed (not Clean or false incomplete scan), got: ${ovfStatus}`
  );

  // 12g. Verify #B1: Rust syn parse errors, empty workspace, and scope_warnings report REVIEW (never Clean or 100/100)
  const brokenWs = path.join(tmpDir, "broken-ws");
  fs.mkdirSync(brokenWs, { recursive: true });
  const brokenFile = path.join(brokenWs, "broken.rs");
  fs.writeFileSync(brokenFile, "pub fn incomplete(\n", "utf-8");
  const brokenDoc = makeTextDocument(brokenFile, mock.Uri, mock.Position, mock.Range);
  const savedCfgForB1 = mock.workspace.getConfiguration;
  const savedWsFolders = mock.workspace.workspaceFolders;
  mock.workspace.getConfiguration = () => ({
    get(key, defVal) {
      if (key === "cliDir") return SOLGUARD_ROOT;
      if (key === "engine") return "rust-syn";
      return defVal;
    },
  });
  const brokenReport = await api.auditDocument(brokenDoc);
  assert(brokenReport, "Expected report on unparseable Rust file");
  assert(Array.isArray(brokenReport.parse_warnings) && brokenReport.parse_warnings.length >= 1, `Expected parse_warnings, got ${JSON.stringify(brokenReport)}`);
  const brokenStatus = mock._state.statusBarItems[0].text;
  assert(
    brokenStatus.includes("Review") &&
      brokenStatus.includes("parse warning") &&
      !brokenStatus.includes("Clean") &&
      !brokenStatus.includes("100/100"),
    `Parse error must display Review (never Clean or 100/100), got: ${brokenStatus}`
  );
  const brokenDiags = mock._state.diagnosticMap.get(brokenFile) || [];
  assert(
    brokenDiags.some((d) => d.code === "SOL-PARSE" && d.message.includes("[REVIEW]")),
    `Parse error must surface a [REVIEW] diagnostic in Problems, got: ${JSON.stringify(brokenDiags)}`
  );

  // Workspace scan containing broken Rust file must also report REVIEW and warn
  mock.workspace.workspaceFolders = [{ uri: mock.Uri.file(brokenWs), name: "broken-ws" }];
  mock._state.warningMessages.length = 0;
  const brokenWsReport = await api.auditWorkspace();
  assert(brokenWsReport && brokenWsReport.parse_warnings.length >= 1, "Expected parse_warnings from workspace scan");
  const brokenWsStatus = mock._state.statusBarItems[0].text;
  assert(
    brokenWsStatus.includes("Review") &&
      brokenWsStatus.includes("parse warning") &&
      !brokenWsStatus.includes("Clean") &&
      !brokenWsStatus.includes("100/100"),
    `Workspace parse error must display Review, got: ${brokenWsStatus}`
  );
  assert(
    mock._state.warningMessages.some((m) => m.includes("REVIEW")),
    `Workspace parse error must trigger REVIEW warning toast, got: ${JSON.stringify(mock._state.warningMessages)}`
  );

  // Empty workspace (0 Rust files) must also report REVIEW (incomplete scan)
  const emptyRsWs = path.join(tmpDir, "empty-rs-ws");
  fs.mkdirSync(emptyRsWs, { recursive: true });
  mock.workspace.workspaceFolders = [{ uri: mock.Uri.file(emptyRsWs), name: "empty-rs-ws" }];
  mock._state.warningMessages.length = 0;
  const emptyWsReport = await api.auditWorkspace();
  assert(emptyWsReport && emptyWsReport.files_scanned.length === 0, "Expected 0 files_scanned on empty workspace");
  const emptyWsStatus = mock._state.statusBarItems[0].text;
  assert(
    emptyWsStatus.includes("Review") && !emptyWsStatus.includes("Clean") && !emptyWsStatus.includes("100/100"),
    `Empty workspace must display Review, got: ${emptyWsStatus}`
  );
  assert(
    mock._state.warningMessages.some((m) => m.includes("REVIEW")),
    "Empty workspace must emit REVIEW warning message"
  );

  // Non-Rust text under Python engine emits scope_warnings -> REVIEW in both single-file and workspace scans
  const nonRustWs = path.join(tmpDir, "non-rust-ws");
  fs.mkdirSync(nonRustWs, { recursive: true });
  const nonRustFile = path.join(nonRustWs, "notes.rs");
  fs.writeFileSync(nonRustFile, "hello world this is plain prose, not rust code\n", "utf-8");
  const nonRustDoc = makeTextDocument(nonRustFile, mock.Uri, mock.Position, mock.Range);
  mock.workspace.getConfiguration = () => ({
    get(key, defVal) {
      if (key === "cliDir") return SOLGUARD_ROOT;
      if (key === "engine") return "python";
      return defVal;
    },
  });
  const nonRustRep = await api.auditDocument(nonRustDoc);
  assert(nonRustRep && Array.isArray(nonRustRep.scope_warnings) && nonRustRep.scope_warnings.length >= 1, "Expected Python scope_warnings on non-Rust text");
  const nonRustStatus = mock._state.statusBarItems[0].text;
  assert(
    nonRustStatus.includes("Review") && !nonRustStatus.includes("Clean") && !nonRustStatus.includes("100/100"),
    `Non-Rust text must report Review (never Clean or 100/100), got: ${nonRustStatus}`
  );
  assert(
    (mock._state.diagnosticMap.get(nonRustFile) || []).some((d) => d.code === "SOL-REVIEW" && d.message.includes("[REVIEW]")),
    "Non-Rust text must surface [REVIEW] diagnostic in Problems"
  );
  mock.workspace.workspaceFolders = [{ uri: mock.Uri.file(nonRustWs), name: "non-rust-ws" }];
  mock._state.warningMessages.length = 0;
  await api.auditWorkspace();
  const nonRustWsStatus = mock._state.statusBarItems[0].text;
  assert(
    nonRustWsStatus.includes("Review") && !nonRustWsStatus.includes("Clean") && !nonRustWsStatus.includes("100/100"),
    `Workspace non-Rust file must report Review, got: ${nonRustWsStatus}`
  );
  assert(
    (mock._state.diagnosticMap.get(nonRustFile) || []).some((d) => d.code === "SOL-REVIEW"),
    "Workspace scan must map scope_warnings onto the affected file diagnostic"
  );

  // 12h. Verify #B2: workspace vs document scan session ordering, atomic snapshot, and GPU triage source safety
  const raceWs = path.join(tmpDir, "race-ws");
  fs.mkdirSync(raceWs, { recursive: true });
  const raceVault = path.join(raceWs, "vault.rs");
  const raceSibling = path.join(raceWs, "sibling.rs");
  fs.writeFileSync(raceVault, vulnSrc, "utf-8");
  fs.writeFileSync(raceSibling, vulnSrc, "utf-8");

  const origRunScan = scannerMod.runSolGuardScan;
  mock.workspace.workspaceFolders = [{ uri: mock.Uri.file(raceWs), name: "race-ws" }];
  mock.workspace.getConfiguration = () => ({
    get(key, defVal) {
      if (key === "cliDir") return SOLGUARD_ROOT;
      if (key === "engine") return "python";
      return defVal;
    },
  });

  // Race A: Save/auditDocument finishes while an older auditWorkspace is in flight -> newer file result wins, sibling still updates
  let releaseRaceA;
  const raceAGate = new Promise((resolve) => { releaseRaceA = resolve; });
  scannerMod.runSolGuardScan = async (...args) => {
    const res = await origRunScan(...args);
    if (args[0] === raceWs) {
      await raceAGate;
    }
    return res;
  };
  try {
    const wsPromise = api.auditWorkspace();
    // Wait briefly so origRunScan on raceWs completes its snapshot read and pauses at raceAGate
    await new Promise((r) => setTimeout(r, 250));
    // Now user fixes vault.rs and runs auditDocument while wsPromise is still pending!
    fs.writeFileSync(raceVault, secureSrc, "utf-8");
    const fixedVaultDoc = makeTextDocument(raceVault, mock.Uri, mock.Position, mock.Range, { version: 2 });
    const newerDocReport = await api.auditDocument(fixedVaultDoc);
    assert.strictEqual(newerDocReport.total_findings, 0, "Newer auditDocument on fixed vault must report 0 findings");
    const statusAfterNewerDoc = mock._state.statusBarItems[0].text;
    assert(statusAfterNewerDoc.includes("100/100"), `Expected 100/100 status after newer doc audit, got: ${statusAfterNewerDoc}`);

    // Release the older workspace scan (whose snapshot still had vulnerable vault.rs + vulnerable sibling.rs)
    releaseRaceA();
    await wsPromise;

    assert.strictEqual(
      (api.findingsStore.get(raceVault) || []).length,
      0,
      "Older workspace scan must NOT overwrite newer file findingsStore"
    );
    assert.strictEqual(
      (mock._state.diagnosticMap.get(raceVault) || []).length,
      0,
      "Older workspace scan must NOT overwrite newer file diagnostics"
    );
    assert.strictEqual(
      api.auditStateStore.get(raceVault)?.text,
      secureSrc,
      "Older workspace scan must NOT overwrite newer file audit snapshot"
    );
    assert.strictEqual(
      mock._state.statusBarItems[0].text,
      statusAfterNewerDoc,
      "Older workspace scan must NOT clobber status bar from newer file audit"
    );
    assert(
      (api.findingsStore.get(raceSibling) || []).length >= 3,
      "Unaffected sibling file must still receive workspace findings"
    );
    assert.strictEqual(
      api.auditStateStore.get(raceSibling)?.text,
      vulnSrc,
      "Unaffected sibling file must preserve exact audited input text"
    );
  } finally {
    scannerMod.runSolGuardScan = origRunScan;
  }

  // Race B: File overwritten on disk DURING workspace scan (auditOnSave=false) -> snapshot keeps PRE-EDIT audited source,
  // Quick Fix is disabled as stale, and GPU triage sends audited snapshot (never post-scan disk text)
  const raceDiskWs = path.join(tmpDir, "race-disk-ws");
  fs.mkdirSync(raceDiskWs, { recursive: true });
  const raceDiskFile = path.join(raceDiskWs, "vault.rs");
  fs.writeFileSync(raceDiskFile, vulnSrc, "utf-8");
  const postScanDiskSrc =
    "// POST_WORKSPACE_SCAN_SECRET_DISK_EDIT\n" +
    vulnSrc.replace("vault.balance = vault.balance - amount;", "vault.balance = vault.balance.saturating_sub(amount);");

  let gpuRaceBody = null;
  const gpuRaceServer = http.createServer((req, res) => {
    let chunks = "";
    req.on("data", (d) => (chunks += d));
    req.on("end", () => {
      gpuRaceBody = JSON.parse(chunks || "{}");
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(sampleLivePayload));
    });
  });
  await new Promise((resolve) => gpuRaceServer.listen(0, "127.0.0.1", resolve));
  const gpuRacePort = gpuRaceServer.address().port;
  try {
    mock.workspace.workspaceFolders = [{ uri: mock.Uri.file(raceDiskWs), name: "race-disk-ws" }];
    mock.workspace.getConfiguration = () => ({
      get(key, defVal) {
        if (key === "cliDir") return SOLGUARD_ROOT;
        if (key === "engine") return "python";
        if (key === "auditOnSave") return false;
        if (key === "gpuTriageUrl") return `http://127.0.0.1:${gpuRacePort}/api/gpu-triage`;
        return defVal;
      },
    });
    scannerMod.runSolGuardScan = async (...args) => {
      const res = await origRunScan(...args);
      if (args[0] === raceDiskWs) {
        // Mutate file on disk AFTER scanner read input snapshot, BEFORE auditWorkspace processes result!
        fs.writeFileSync(raceDiskFile, postScanDiskSrc, "utf-8");
      }
      return res;
    };
    await api.auditWorkspace();
    scannerMod.runSolGuardScan = origRunScan;

    const storedSnap = api.auditStateStore.get(raceDiskFile);
    assert(storedSnap, "Expected auditStateStore entry after workspace scan");
    assert.strictEqual(
      storedSnap.text,
      vulnSrc,
      "Workspace scan must store exact audited input snapshot, NOT re-read post-scan disk text"
    );
    assert(
      !storedSnap.text.includes("POST_WORKSPACE_SCAN_SECRET_DISK_EDIT"),
      "Post-scan disk mutation must never enter auditStateStore"
    );

    const diskUpdatedDoc = makeTextDocument(raceDiskFile, mock.Uri, mock.Position, mock.Range, {
      version: 2,
      isDirty: false,
      text: postScanDiskSrc,
    });
    mock.workspace.textDocuments = [diskUpdatedDoc];
    mock.window.activeTextEditor = { document: diskUpdatedDoc };
    const wsFindings = api.findingsStore.get(raceDiskFile) || [];
    const wsSol003 = wsFindings.find((f) => f.rule_id === "SOL-003");
    assert(wsSol003, "Expected SOL-003 finding from workspace scan");
    const wsActions = mock._state.registeredProviders.codeActions.provideCodeActions(
      diskUpdatedDoc,
      new mock.Range(wsSol003.line - 1, 0, wsSol003.line - 1, 40),
      { diagnostics: mock._state.diagnosticMap.get(raceDiskFile) || [] }
    );
    const wsQf = wsActions.find((a) => a.title.includes("Quick Fix [SOL-003]"));
    assert(wsQf && wsQf.disabled && !wsQf.edit, "Disk edit during workspace scan must disable stale Quick Fix");

    mock._state.warningPrompts.length = 0;
    mock._state.setWarningChoice(({ items }) => items[0]);
    const triageCmd = mock._state.registeredCommands.get("solguard.aiTriageFinding");
    await triageCmd(wsSol003, raceDiskFile);
    assert(gpuRaceBody && gpuRaceBody.source === vulnSrc, "GPU triage after workspace scan must send exact audited snapshot");
    assert(
      !String(gpuRaceBody.source).includes("POST_WORKSPACE_SCAN_SECRET_DISK_EDIT"),
      "GPU triage must never pair old workspace finding with newer post-scan disk text"
    );
    assert(
      mock._state.warningPrompts[0]?.options?.detail?.includes("File changes saved after the last audit are excluded"),
      `Expected post-audit disk change disclosure in consent modal, got: ${mock._state.warningPrompts[0]?.options?.detail}`
    );
  } finally {
    scannerMod.runSolGuardScan = origRunScan;
    mock._state.setWarningChoice(undefined);
    await new Promise((resolve) => gpuRaceServer.close(resolve));
  }

  // Race C & D: Overlapping workspace scans (W1 slow vs W2 fast) + slow auditDocument vs fast auditWorkspace + close during scan
  const raceOverlapWs = path.join(tmpDir, "race-overlap-ws");
  fs.mkdirSync(raceOverlapWs, { recursive: true });
  const overlapFile = path.join(raceOverlapWs, "vault.rs");
  fs.writeFileSync(overlapFile, vulnSrc, "utf-8");
  mock.workspace.workspaceFolders = [{ uri: mock.Uri.file(raceOverlapWs), name: "race-overlap-ws" }];
  mock.workspace.getConfiguration = () => ({
    get(key, defVal) {
      if (key === "cliDir") return SOLGUARD_ROOT;
      if (key === "engine") return "python";
      return defVal;
    },
  });

  // Race C: W1 slow (vulnerable) vs W2 fast (secure) -> W1 resolving late is discarded
  let releaseW1;
  const w1Gate = new Promise((resolve) => { releaseW1 = resolve; });
  let wsCallCount = 0;
  scannerMod.runSolGuardScan = async (...args) => {
    const idx = ++wsCallCount;
    const res = await origRunScan(...args);
    if (idx === 1) await w1Gate;
    return res;
  };
  try {
    const w1 = api.auditWorkspace();
    await new Promise((r) => setTimeout(r, 200));
    fs.writeFileSync(overlapFile, secureSrc, "utf-8");
    await api.auditWorkspace(); // W2 finishes with 0 findings
    assert.strictEqual((api.findingsStore.get(overlapFile) || []).length, 0);
    releaseW1();
    await w1;
    assert.strictEqual((api.findingsStore.get(overlapFile) || []).length, 0, "Stale W1 must not overwrite newer W2");
  } finally {
    scannerMod.runSolGuardScan = origRunScan;
  }

  // Race D: Slow auditDocument (vulnerable) vs fast auditWorkspace (secure) -> slow auditDocument resolving late is discarded
  let releaseSlowDoc;
  const slowDocGate = new Promise((resolve) => { releaseSlowDoc = resolve; });
  scannerMod.runSolGuardScan = async (...args) => {
    const res = await origRunScan(...args);
    if (args[0] === overlapFile) await slowDocGate;
    return res;
  };
  try {
    const slowDoc = makeTextDocument(overlapFile, mock.Uri, mock.Position, mock.Range, { version: 1, text: vulnSrc });
    const d1 = api.auditDocument(slowDoc);
    await new Promise((r) => setTimeout(r, 200));
    await api.auditWorkspace(); // disk has secureSrc -> 0 findings, advances fileScanSeq
    releaseSlowDoc();
    await d1;
    assert.strictEqual((api.findingsStore.get(overlapFile) || []).length, 0, "Older auditDocument must not overwrite newer auditWorkspace");
  } finally {
    scannerMod.runSolGuardScan = origRunScan;
  }

  // Race E: Closing a file during an in-flight auditDocument prevents resurrecting stale diagnostics
  let releaseCloseDoc;
  const closeDocGate = new Promise((resolve) => { releaseCloseDoc = resolve; });
  scannerMod.runSolGuardScan = async (...args) => {
    const res = await origRunScan(...args);
    if (args[0] === overlapFile) await closeDocGate;
    return res;
  };
  try {
    const closingDoc = makeTextDocument(overlapFile, mock.Uri, mock.Position, mock.Range, { version: 3, text: vulnSrc });
    const dClose = api.auditDocument(closingDoc);
    await new Promise((r) => setTimeout(r, 200));
    for (const listener of mock._state.closeListeners) {
      listener(closingDoc);
    }
    releaseCloseDoc();
    await dClose;
    assert.strictEqual(mock._state.diagnosticMap.has(overlapFile), false, "Closed file must not receive stale diagnostics");
    assert.strictEqual(api.findingsStore.has(overlapFile), false, "Closed file must not receive stale findings");
  } finally {
    scannerMod.runSolGuardScan = origRunScan;
  }

  // 12i. Verify #B2 (unreadable files/dirs, broken symlinks, non-UTF-8, implementation; -> REVIEW across both engines)
  const b2Ws = path.join(tmpDir, "b2-unreadable-ws");
  fs.mkdirSync(b2Ws, { recursive: true });
  const b2Safe = path.join(b2Ws, "safe.rs");
  const b2LockedFile = path.join(b2Ws, "locked_secret.rs");
  const b2LockedDir = path.join(b2Ws, "locked_dir");
  const b2BrokenLink = path.join(b2Ws, "broken_link.rs");
  const b2BadUtf8 = path.join(b2Ws, "bad_utf8.rs");
  fs.writeFileSync(b2Safe, secureSrc, "utf-8");
  fs.writeFileSync(b2LockedFile, vulnSrc, "utf-8");
  fs.mkdirSync(b2LockedDir, { recursive: true });
  fs.writeFileSync(path.join(b2LockedDir, "hidden.rs"), vulnSrc, "utf-8");
  fs.symlinkSync("/nonexistent/solguard-target.rs", b2BrokenLink);
  fs.writeFileSync(b2BadUtf8, Buffer.from([0xff, 0xfe, 0xfd, 0x20, 0x66, 0x6e]));
  fs.chmodSync(b2LockedFile, 0o000);
  fs.chmodSync(b2LockedDir, 0o000);
  try {
    for (const eng of ["python", "rust-syn"]) {
      mock.workspace.workspaceFolders = [{ uri: mock.Uri.file(b2Ws), name: "b2-unreadable-ws" }];
      mock.workspace.getConfiguration = () => ({
        get(key, defVal) {
          if (key === "cliDir") return SOLGUARD_ROOT;
          if (key === "engine") return eng;
          return defVal;
        },
      });
      mock._state.warningMessages.length = 0;
      const b2Rep = await api.auditWorkspace();
      assert(b2Rep, `Expected workspace report for ${eng}`);
      assert.strictEqual(b2Rep.grade, "REVIEW", `Unreadable files must force grade=REVIEW (${eng}), got ${b2Rep.grade}`);
      assert.strictEqual(b2Rep.security_score, null, `Unreadable files must withhold score (${eng}), got ${b2Rep.security_score}`);
      const joinedWarn = (b2Rep.scope_warnings || []).join("\n");
      assert(joinedWarn.includes("locked_secret.rs"), `Missing unreadable file warning (${eng}): ${joinedWarn}`);
      assert(joinedWarn.includes("locked_dir"), `Missing unreadable dir warning (${eng}): ${joinedWarn}`);
      assert(joinedWarn.includes("broken_link.rs"), `Missing broken symlink warning (${eng}): ${joinedWarn}`);
      assert(joinedWarn.includes("bad_utf8.rs"), `Missing bad UTF-8 warning (${eng}): ${joinedWarn}`);
      const b2Status = mock._state.statusBarItems[0].text;
      assert(
        b2Status.includes("Review") && !b2Status.includes("Clean") && !b2Status.includes("100/100") && !b2Status.includes("null"),
        `Status bar must display Review for unreadable sources (${eng}), got: ${b2Status}`
      );
      assert(
        (mock._state.diagnosticMap.get(b2LockedFile) || []).some((d) => d.code === "SOL-REVIEW" && d.message.includes("[REVIEW]")),
        `Problems must attach [REVIEW] diagnostic to unreadable file (${eng})`
      );
      assert(
        (mock._state.diagnosticMap.get(b2LockedDir) || []).some((d) => d.code === "SOL-REVIEW" && d.message.includes("[REVIEW]")),
        `Problems must attach [REVIEW] diagnostic to unreadable directory (${eng})`
      );
      assert(
        (mock._state.diagnosticMap.get(b2BrokenLink) || []).some((d) => d.code === "SOL-REVIEW" && d.message.includes("[REVIEW]")),
        `Problems must attach [REVIEW] diagnostic to broken symlink (${eng})`
      );
      assert(
        mock._state.warningMessages.some((m) => m.includes("SolGuard Workspace REVIEW")),
        `Workspace REVIEW toast expected (${eng})`
      );
    }

    // Direct scan on a broken symlink must return REVIEW (not crash with FileNotFoundError)
    const directBroken = await scannerMod.runSolGuardScan(b2BrokenLink, "python3", SOLGUARD_ROOT, "python");
    assert.strictEqual(directBroken.grade, "REVIEW");
    assert((directBroken.scope_warnings || []).some((w) => w.includes("broken_link.rs")));

    // #B1 parity in VS Code: "implementation;" must produce REVIEW (never 100/100 or Clean)
    const implWs = path.join(tmpDir, "b1-impl-ws");
    fs.mkdirSync(implWs, { recursive: true });
    const implFile = path.join(implWs, "impl_only.rs");
    fs.writeFileSync(implFile, "implementation;\n", "utf-8");
    mock.workspace.getConfiguration = () => ({
      get(key, defVal) {
        if (key === "cliDir") return SOLGUARD_ROOT;
        if (key === "engine") return "python";
        return defVal;
      },
    });
    const implDoc = makeTextDocument(implFile, mock.Uri, mock.Position, mock.Range);
    const implRep = await api.auditDocument(implDoc);
    assert(implRep && implRep.grade === "REVIEW" && implRep.security_score === null, `implementation; must require REVIEW: ${JSON.stringify(implRep)}`);
    assert(
      mock._state.statusBarItems[0].text.includes("Review") && !mock._state.statusBarItems[0].text.includes("100/100"),
      `implementation; status bar must say Review, got: ${mock._state.statusBarItems[0].text}`
    );
    assert(
      (mock._state.diagnosticMap.get(implFile) || []).some((d) => d.code === "SOL-REVIEW" && d.message.includes("[REVIEW]")),
      "implementation; must emit [REVIEW] diagnostic in Problems"
    );
  } finally {
    fs.chmodSync(b2LockedFile, 0o644);
    fs.chmodSync(b2LockedDir, 0o755);
  }

  // 12j. Verify #B4 (multi-root workspace architecture, scoped clearing, prefix safety, external files, partial failure)
  const mrBase = path.join(tmpDir, "mr-scope");
  const mrCleanA = path.join(mrBase, "ws");
  const mrPrefixSibling = path.join(mrBase, "ws-extra");
  const mrVulnB = path.join(mrBase, "folder-b");
  const mrExternal = path.join(mrBase, "external-standalone");
  fs.mkdirSync(mrCleanA, { recursive: true });
  fs.mkdirSync(mrPrefixSibling, { recursive: true });
  fs.mkdirSync(mrVulnB, { recursive: true });
  fs.mkdirSync(mrExternal, { recursive: true });

  const cleanAFile = path.join(mrCleanA, "safe.rs");
  const prefixSiblingFile = path.join(mrPrefixSibling, "sibling_vuln.rs");
  const vulnBFile = path.join(mrVulnB, "vault_b.rs");
  const externalFile = path.join(mrExternal, "outside.rs");
  fs.writeFileSync(cleanAFile, secureSrc, "utf-8");
  fs.writeFileSync(prefixSiblingFile, vulnSrc, "utf-8");
  fs.writeFileSync(vulnBFile, vulnSrc, "utf-8");
  fs.writeFileSync(externalFile, vulnSrc, "utf-8");

  assert.strictEqual(ext.isPathWithinRoot(cleanAFile, mrCleanA), true);
  assert.strictEqual(ext.isPathWithinRoot(prefixSiblingFile, mrCleanA), false, "Prefix-similar sibling path must NOT match root");
  assert.strictEqual(ext.isPathWithinRoot(externalFile, mrCleanA), false);

  mock.workspace.getConfiguration = () => ({
    get(key, defVal) {
      if (key === "cliDir") return SOLGUARD_ROOT;
      if (key === "engine") return "python";
      return defVal;
    },
  });

  // Seed diagnostics in folder-b, ws-extra (prefix collision), and external standalone file
  await api.auditDocument(makeTextDocument(vulnBFile, mock.Uri, mock.Position, mock.Range));
  await api.auditDocument(makeTextDocument(prefixSiblingFile, mock.Uri, mock.Position, mock.Range));
  await api.auditDocument(makeTextDocument(externalFile, mock.Uri, mock.Position, mock.Range));
  const initialBCount = (mock._state.diagnosticMap.get(vulnBFile) || []).length;
  const initialPrefixCount = (mock._state.diagnosticMap.get(prefixSiblingFile) || []).length;
  const initialExternalCount = (mock._state.diagnosticMap.get(externalFile) || []).length;
  assert(initialBCount >= 3 && initialPrefixCount >= 3 && initialExternalCount >= 3);

  // Scoped scan of ONLY ws (clean) must preserve folder-b, ws-extra (prefix collision), and external standalone diagnostics
  mock.workspace.workspaceFolders = [{ uri: mock.Uri.file(mrCleanA), name: "ws" }];
  await api.auditWorkspace();
  assert.strictEqual((mock._state.diagnosticMap.get(vulnBFile) || []).length, initialBCount, "Scanning ws must not wipe folder-b diagnostics");
  assert.strictEqual((mock._state.diagnosticMap.get(prefixSiblingFile) || []).length, initialPrefixCount, "Scanning ws must not wipe ws-extra diagnostics");
  assert.strictEqual((mock._state.diagnosticMap.get(externalFile) || []).length, initialExternalCount, "Scanning ws must not wipe external standalone file diagnostics");
  assert(api.findingsStore.get(vulnBFile)?.length === initialBCount, "folder-b findingsStore must stay intact");
  assert(api.auditStateStore.has(vulnBFile), "folder-b auditStateStore must stay intact");

  // Multi-root auditWorkspace([ws, folder-b]) scans BOTH folders and keeps external/prefix-sibling untouched
  mock.workspace.workspaceFolders = [
    { uri: mock.Uri.file(mrCleanA), name: "ws" },
    { uri: mock.Uri.file(mrVulnB), name: "folder-b" },
  ];
  const mrReport = await api.auditWorkspace();
  assert(mrReport, "Expected combined multi-root workspace report");
  assert(mrReport.files_scanned.some((f) => f.includes("ws/safe.rs")), `Expected ws/safe.rs in multi-root files_scanned: ${JSON.stringify(mrReport.files_scanned)}`);
  assert(mrReport.files_scanned.some((f) => f.includes("folder-b/vault_b.rs")), `Expected folder-b/vault_b.rs in multi-root files_scanned: ${JSON.stringify(mrReport.files_scanned)}`);
  assert(mrReport.total_findings >= 3, `Expected multi-root findings from folder-b, got ${mrReport.total_findings}`);
  assert((mock._state.diagnosticMap.get(vulnBFile) || []).length >= 3, "folder-b diagnostics must be populated after multi-root scan");
  assert.strictEqual((mock._state.diagnosticMap.get(externalFile) || []).length, initialExternalCount, "External file diagnostics must remain untouched");
  assert.strictEqual((mock._state.diagnosticMap.get(prefixSiblingFile) || []).length, initialPrefixCount, "Unscanned sibling folder diagnostics must remain untouched");

  // Multi-root partial failure: second folder missing -> folder-b diagnostics preserved, combined result is REVIEW
  const missingRoot = path.join(mrBase, "does-not-exist-folder");
  mock.workspace.workspaceFolders = [
    { uri: mock.Uri.file(mrCleanA), name: "ws" },
    { uri: mock.Uri.file(missingRoot), name: "missing-folder" },
  ];
  const partialFailRep = await api.auditWorkspace();
  assert(partialFailRep && partialFailRep.grade === "REVIEW" && partialFailRep.security_score === null, "Partial multi-root failure must force REVIEW");
  assert((partialFailRep.scope_warnings || []).some((w) => w.includes("missing-folder")), `Expected missing-folder warning: ${JSON.stringify(partialFailRep.scope_warnings)}`);
  assert((mock._state.diagnosticMap.get(vulnBFile) || []).length >= 3, "Prior diagnostics outside succeededRoots must remain intact");

  // Fixing folder-b on disk and re-scanning [ws, folder-b] cleanly clears folder-b diagnostics
  fs.writeFileSync(vulnBFile, secureSrc, "utf-8");
  mock.workspace.workspaceFolders = [
    { uri: mock.Uri.file(mrCleanA), name: "ws" },
    { uri: mock.Uri.file(mrVulnB), name: "folder-b" },
  ];
  const mrFixedRep = await api.auditWorkspace();
  assert(mrFixedRep && mrFixedRep.total_findings === 0 && mrFixedRep.security_score === 100, `Expected clean 100/100 after fixing folder-b, got ${JSON.stringify(mrFixedRep)}`);
  assert.strictEqual(mock._state.diagnosticMap.has(vulnBFile), false, "Fixed folder-b diagnostics must be cleared after scoped clean scan");
  assert.strictEqual((mock._state.diagnosticMap.get(externalFile) || []).length, initialExternalCount, "External standalone diagnostics must STILL remain intact");

  // 12k. Verify #B5 (GPU session scanSeq binding: CodeAction arg, stale session rejection, same-line different-session, close-during-stale, modal TOCTOU)
  const b5Dir = path.join(tmpDir, "b5-gpu-session");
  fs.mkdirSync(b5Dir, { recursive: true });
  const b5File = path.join(b5Dir, "vault.rs");
  fs.writeFileSync(b5File, vulnSrc, "utf-8");

  let b5ReqCount = 0;
  let b5LastBody = null;
  const b5Server = http.createServer((req, res) => {
    let chunks = "";
    req.on("data", (d) => (chunks += d));
    req.on("end", () => {
      b5ReqCount += 1;
      b5LastBody = JSON.parse(chunks || "{}");
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(sampleLivePayload));
    });
  });
  await new Promise((resolve) => b5Server.listen(0, "127.0.0.1", resolve));
  const b5Port = b5Server.address().port;
  try {
    mock.workspace.getConfiguration = () => ({
      get(key, defVal) {
        if (key === "cliDir") return SOLGUARD_ROOT;
        if (key === "engine") return "python";
        if (key === "gpuTriageUrl") return `http://127.0.0.1:${b5Port}/api/gpu-triage`;
        return defVal;
      },
    });
    const b5TriageCmd = mock._state.registeredCommands.get("solguard.aiTriageFinding");
    const b5Doc1 = makeTextDocument(b5File, mock.Uri, mock.Position, mock.Range, { version: 1, text: vulnSrc });
    mock.workspace.textDocuments = [b5Doc1];
    mock.window.activeTextEditor = { document: b5Doc1 };
    await api.auditDocument(b5Doc1);
    const snap1 = api.auditStateStore.get(b5File);
    const sol003S1 = (api.findingsStore.get(b5File) || []).find((f) => f.rule_id === "SOL-003");
    assert(snap1 && typeof snap1.scanSeq === "number" && sol003S1 && sol003S1.scan_seq === snap1.scanSeq);

    const actionsS1 = mock._state.registeredProviders.codeActions.provideCodeActions(
      b5Doc1,
      new mock.Range(sol003S1.line - 1, 0, sol003S1.line - 1, 40),
      { diagnostics: mock._state.diagnosticMap.get(b5File) || [] }
    );
    const aiActionS1 = actionsS1.find((a) => a.command?.command === "solguard.aiTriageFinding");
    assert(aiActionS1 && aiActionS1.command.arguments.length === 3, `GPU CodeAction must pass [finding, fsPath, scanSeq], got: ${JSON.stringify(aiActionS1?.command?.arguments)}`);
    assert.strictEqual(aiActionS1.command.arguments[2], snap1.scanSeq);

    // Case A: Scan #2 runs with DIFFERENT source (even keeping SOL-003 at the exact same line!) -> stale S1 action MUST be rejected!
    const vulnSrcV2 = vulnSrc.replace("pub struct VaultState", "// SCAN2_DIFFERENT_SECRET_BODY\npub struct VaultState");
    const b5Doc2 = makeTextDocument(b5File, mock.Uri, mock.Position, mock.Range, { version: 2, text: vulnSrcV2 });
    mock.workspace.textDocuments = [b5Doc2];
    mock.window.activeTextEditor = { document: b5Doc2 };
    await api.auditDocument(b5Doc2);
    const snap2 = api.auditStateStore.get(b5File);
    assert(snap2 && snap2.scanSeq > snap1.scanSeq, "Second audit must advance scanSeq");

    mock._state.warningMessages.length = 0;
    mock._state.setWarningChoice(({ items }) => items[0]);
    const panelsBeforeStale = mock._state.openedPanels.length;
    await b5TriageCmd(...aiActionS1.command.arguments);
    assert.strictEqual(b5ReqCount, 0, "Stale GPU CodeAction from session #1 must send 0 HTTP requests after session #2");
    assert.strictEqual(mock._state.openedPanels.length, panelsBeforeStale, "Stale GPU CodeAction must open 0 panels");
    assert(
      mock._state.warningMessages.some((m) => m.includes("stale finding") && m.includes(`#${snap1.scanSeq}`)),
      `Expected stale session warning, got: ${JSON.stringify(mock._state.warningMessages)}`
    );

    // Case B: TOCTOU — file re-audited WHILE modal confirmation is open -> post-modal check sends 0 requests!
    const actionsS2 = mock._state.registeredProviders.codeActions.provideCodeActions(
      b5Doc2,
      new mock.Range(sol003S1.line - 1, 0, sol003S1.line - 1, 40),
      { diagnostics: mock._state.diagnosticMap.get(b5File) || [] }
    );
    const aiActionS2 = actionsS2.find((a) => a.command?.command === "solguard.aiTriageFinding");
    assert.strictEqual(aiActionS2.command.arguments[2], snap2.scanSeq);
    const b5Doc3 = makeTextDocument(b5File, mock.Uri, mock.Position, mock.Range, { version: 3, text: secureSrc });
    mock._state.setWarningChoice(async ({ items }) => {
      // Simulate a new audit landing while user is reading the modal dialog
      await api.auditDocument(b5Doc3);
      return items[0];
    });
    await b5TriageCmd(...aiActionS2.command.arguments);
    assert.strictEqual(b5ReqCount, 0, "TOCTOU re-audit during modal dialog must send 0 HTTP requests");

    // Case C: File closed after CodeAction generated -> stale CodeAction sends 0 requests (never falls back to disk!)
    await api.auditDocument(b5Doc1);
    const snap4 = api.auditStateStore.get(b5File);
    const actionsS4 = mock._state.registeredProviders.codeActions.provideCodeActions(
      b5Doc1,
      new mock.Range(sol003S1.line - 1, 0, sol003S1.line - 1, 40),
      { diagnostics: mock._state.diagnosticMap.get(b5File) || [] }
    );
    const aiActionS4 = actionsS4.find((a) => a.command?.command === "solguard.aiTriageFinding");
    assert.strictEqual(aiActionS4.command.arguments[2], snap4.scanSeq);
    for (const listener of mock._state.closeListeners) {
      listener(b5Doc1);
    }
    mock._state.setWarningChoice(({ items }) => items[0]);
    await b5TriageCmd(...aiActionS4.command.arguments);
    assert.strictEqual(b5ReqCount, 0, "GPU CodeAction after document close must send 0 HTTP requests");

    // Case D: Fresh session CodeAction succeeds and sends exact snapshot
    await api.auditDocument(b5Doc1);
    const snap5 = api.auditStateStore.get(b5File);
    const actionsS5 = mock._state.registeredProviders.codeActions.provideCodeActions(
      b5Doc1,
      new mock.Range(sol003S1.line - 1, 0, sol003S1.line - 1, 40),
      { diagnostics: mock._state.diagnosticMap.get(b5File) || [] }
    );
    const aiActionS5 = actionsS5.find((a) => a.command?.command === "solguard.aiTriageFinding");
    assert.strictEqual(aiActionS5.command.arguments[2], snap5.scanSeq);
    await b5TriageCmd(...aiActionS5.command.arguments);
    assert.strictEqual(b5ReqCount, 1, "Fresh session GPU CodeAction must succeed");
    assert.strictEqual(b5LastBody && b5LastBody.source, vulnSrc);
  } finally {
    mock._state.setWarningChoice(undefined);
    await new Promise((resolve) => b5Server.close(resolve));
  }

  // 12l. Verify #B2: workspace scan preserves unsaved editor buffers, diagnostics, Quick Fix, Hover, GPU & multi-root
  const dirtyWsBase = path.join(tmpDir, "b2-dirty-ws");
  const dirtyWsA = path.join(dirtyWsBase, "ws-a");
  const dirtyWsB = path.join(dirtyWsBase, "ws-b");
  const dirtyWsSibling = path.join(dirtyWsBase, "ws-a-extra");
  for (const d of [dirtyWsA, dirtyWsB, dirtyWsSibling]) {
    fs.mkdirSync(d, { recursive: true });
  }
  const dirtyFileA = path.join(dirtyWsA, "vault.rs");
  const dirtyFileB = path.join(dirtyWsB, "scope.rs");
  const dirtyFileSib = path.join(dirtyWsSibling, "sibling.rs");
  fs.writeFileSync(dirtyFileA, secureSrc, "utf-8"); // Disk is CLEAN!
  fs.writeFileSync(dirtyFileB, secureSrc, "utf-8"); // Disk is CLEAN!
  fs.writeFileSync(dirtyFileSib, vulnSrc, "utf-8");

  let dirtyGpuBody = null;
  let dirtyGpuReqCount = 0;
  const dirtyGpuServer = http.createServer((req, res) => {
    let chunks = "";
    req.on("data", (d) => (chunks += d));
    req.on("end", () => {
      dirtyGpuReqCount += 1;
      dirtyGpuBody = JSON.parse(chunks || "{}");
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(sampleLivePayload));
    });
  });
  await new Promise((resolve) => dirtyGpuServer.listen(0, "127.0.0.1", resolve));
  const dirtyGpuPort = dirtyGpuServer.address().port;
  try {
    // 12l-1. Clean disk, dirty vulnerable editor -> auditDocument then auditWorkspace on BOTH python and rust-syn
    for (const eng of ["python", "rust-syn"]) {
      mock.workspace.getConfiguration = () => ({
        get(key, defVal) {
          if (key === "cliDir") return SOLGUARD_ROOT;
          if (key === "engine") return eng;
          if (key === "auditOnSave") return false;
          if (key === "gpuTriageUrl") return `http://127.0.0.1:${dirtyGpuPort}/api/gpu-triage`;
          return defVal;
        },
      });
      mock.workspace.workspaceFolders = [{ uri: mock.Uri.file(dirtyWsA), name: "ws-a" }];
      const dirtyDocA = makeTextDocument(dirtyFileA, mock.Uri, mock.Position, mock.Range, {
        version: 2,
        isDirty: true,
        text: vulnSrc,
      });
      mock.workspace.textDocuments = [dirtyDocA];
      mock.window.activeTextEditor = { document: dirtyDocA };

      const docRep = await api.auditDocument(dirtyDocA);
      assert(docRep && docRep.total_findings >= 3, `Expected >=3 findings on dirty buffer (${eng})`);
      const beforeCount = (mock._state.diagnosticMap.get(dirtyFileA) || []).length;
      assert(beforeCount >= 3);

      const wsRep = await api.auditWorkspace();
      assert(wsRep && wsRep.total_findings >= 3, `Workspace scan must NOT wipe unsaved findings (${eng}), got ${JSON.stringify(wsRep)}`);
      assert(wsRep.security_score !== 100, `Workspace scan must NOT report 100/100 on dirty vuln (${eng})`);
      const afterDiags = mock._state.diagnosticMap.get(dirtyFileA) || [];
      assert(afterDiags.length >= 3, `Diagnostics for dirty file must persist after workspace scan (${eng})`);
      const wsStatus = mock._state.statusBarItems[0].text;
      assert(!wsStatus.includes("Clean") && !wsStatus.includes("100/100"), `Status bar must not say Clean/100/100 (${eng}): ${wsStatus}`);

      // Quick Fix, Hover, and GPU Triage must stay functional and aligned with the unsaved buffer
      const wsSol003 = (api.findingsStore.get(dirtyFileA) || []).find((f) => f.rule_id === "SOL-003");
      assert(wsSol003, `Expected SOL-003 in findingsStore after workspace scan (${eng})`);
      const qfActions = mock._state.registeredProviders.codeActions.provideCodeActions(
        dirtyDocA,
        new mock.Range(wsSol003.line - 1, 0, wsSol003.line - 1, 40),
        { diagnostics: afterDiags }
      );
      const qf = qfActions.find((a) => a.title.includes("Quick Fix [SOL-003]"));
      assert(qf && qf.edit && !qf.disabled, `Quick Fix must remain enabled for matching unsaved snapshot (${eng})`);
      const hov = mock._state.registeredProviders.hover.provideHover(dirtyDocA, new mock.Position(wsSol003.line - 1, 8));
      assert(hov && !hov.contents.value.includes("Stale audit"), `Hover should not warn stale when workspace scan audited live dirty version (${eng})`);

      // Subsequent unsaved edit disables stale Quick Fix immediately and excludes newer secret from GPU triage
      const dirtyDocAv3 = makeTextDocument(dirtyFileA, mock.Uri, mock.Position, mock.Range, {
        version: 3,
        isDirty: true,
        text: vulnSrc + "\n// UNPUBLISHED_V3_SECRET\n",
      });
      mock.workspace.textDocuments = [dirtyDocAv3];
      mock.window.activeTextEditor = { document: dirtyDocAv3 };
      const staleActions = mock._state.registeredProviders.codeActions.provideCodeActions(
        dirtyDocAv3,
        new mock.Range(wsSol003.line - 1, 0, wsSol003.line - 1, 40),
        { diagnostics: afterDiags }
      );
      const staleQf = staleActions.find((a) => a.title.includes("Quick Fix [SOL-003]"));
      assert(staleQf && staleQf.disabled && !staleQf.edit, `Further unsaved edit after workspace scan must disable Quick Fix (${eng})`);

      const aiAction = qfActions.find((a) => a.command?.command === "solguard.aiTriageFinding");
      assert(aiAction, `Expected GPU CodeAction after workspace scan (${eng})`);
      dirtyGpuBody = null;
      const reqBefore = dirtyGpuReqCount;
      mock._state.setWarningChoice(({ items }) => items[0]);
      await mock._state.registeredCommands.get("solguard.aiTriageFinding")(...aiAction.command.arguments);
      assert.strictEqual(dirtyGpuReqCount, reqBefore + 1, `GPU triage must send 1 request for workspace dirty snapshot (${eng})`);
      assert.strictEqual(dirtyGpuBody && dirtyGpuBody.source, vulnSrc, `GPU triage must send audited dirty buffer, not disk clean text (${eng})`);
      assert(!String(dirtyGpuBody.source).includes("UNPUBLISHED_V3_SECRET"), `GPU triage must exclude newer post-scan edits (${eng})`);
    }

    // 12l-2. Multi-root [ws-a, ws-b] with never-audited dirty vuln + dirty unconfirmed Rust + unscanned prefix sibling
    mock.workspace.getConfiguration = () => ({
      get(key, defVal) {
        if (key === "cliDir") return SOLGUARD_ROOT;
        if (key === "engine") return "python";
        if (key === "auditOnSave") return false;
        return defVal;
      },
    });
    mock.workspace.textDocuments = [];
    mock.window.activeTextEditor = undefined;
    // Seed unscanned prefix-sibling diagnostics first
    const sibDoc = makeTextDocument(dirtyFileSib, mock.Uri, mock.Position, mock.Range, { version: 1, isDirty: false });
    await api.auditDocument(sibDoc);
    const sibBefore = (mock._state.diagnosticMap.get(dirtyFileSib) || []).length;
    assert(sibBefore >= 3);

    // Clear dirtyFileA/B prior state to prove auditWorkspace catches NEVER-audited dirty editors too
    mock._state.diagnosticMap.delete(dirtyFileA);
    api.findingsStore.delete(dirtyFileA);
    api.auditStateStore.delete(dirtyFileA);

    const freshDirtyA = makeTextDocument(dirtyFileA, mock.Uri, mock.Position, mock.Range, {
      version: 5,
      isDirty: true,
      text: vulnSrc,
    });
    const freshDirtyB = makeTextDocument(dirtyFileB, mock.Uri, mock.Position, mock.Range, {
      version: 2,
      isDirty: true,
      text: "implementation;\n",
    });
    mock.workspace.textDocuments = [freshDirtyA, freshDirtyB];
    mock.workspace.workspaceFolders = [
      { uri: mock.Uri.file(dirtyWsA), name: "ws-a" },
      { uri: mock.Uri.file(dirtyWsB), name: "ws-b" },
    ];
    const mrDirtyRep = await api.auditWorkspace();
    assert(mrDirtyRep && mrDirtyRep.grade === "REVIEW" && mrDirtyRep.security_score === null, `Multi-root dirty unconfirmed Rust must force REVIEW: ${JSON.stringify(mrDirtyRep)}`);
    assert(mrDirtyRep.total_findings >= 3, "Multi-root workspace scan must detect never-audited dirty vuln in ws-a");
    assert((mock._state.diagnosticMap.get(dirtyFileA) || []).length >= 3, "ws-a dirty findings must be reported in Problems");
    assert(
      (mock._state.diagnosticMap.get(dirtyFileB) || []).some((d) => d.code === "SOL-REVIEW" && d.message.includes("[REVIEW]")),
      "ws-b dirty incomplete Rust must produce [REVIEW] diagnostic"
    );
    assert.strictEqual((mock._state.diagnosticMap.get(dirtyFileSib) || []).length, sibBefore, "Prefix-similar ws-a-extra must remain untouched");

    // 12l-3. Mid-scan dirty edit TOCTOU: file becomes dirty while async auditWorkspace is running -> REVIEW (never Clean 100/100)
    const cleanOnlyDocA = makeTextDocument(dirtyFileA, mock.Uri, mock.Position, mock.Range, {
      version: 6,
      isDirty: false,
      text: secureSrc,
    });
    mock.workspace.workspaceFolders = [{ uri: mock.Uri.file(dirtyWsA), name: "ws-a" }];
    mock.workspace.textDocuments = [cleanOnlyDocA];
    mock.window.activeTextEditor = { document: cleanOnlyDocA };
    let releaseMidScan;
    const midScanGate = new Promise((resolve) => { releaseMidScan = resolve; });
    scannerMod.runSolGuardScan = async (...args) => {
      const res = await origRunScan(...args);
      if (args[0] === dirtyWsA) await midScanGate;
      return res;
    };
    try {
      const wsMidTask = api.auditWorkspace();
      await new Promise((r) => setTimeout(r, 200));
      // User starts typing a vulnerability mid-scan without saving or calling auditDocument!
      const midDirtyDoc = makeTextDocument(dirtyFileA, mock.Uri, mock.Position, mock.Range, {
        version: 7,
        isDirty: true,
        text: vulnSrc,
      });
      mock.workspace.textDocuments = [midDirtyDoc];
      mock.window.activeTextEditor = { document: midDirtyDoc };
      releaseMidScan();
      const midRep = await wsMidTask;
      assert(midRep && midRep.grade === "REVIEW" && midRep.security_score === null, `Mid-scan dirty edit must force REVIEW, got ${JSON.stringify(midRep)}`);
      assert(
        (mock._state.diagnosticMap.get(dirtyFileA) || []).some((d) => d.code === "SOL-REVIEW" && d.message.includes("changed during workspace scan")),
        "Mid-scan dirty drift must attach [REVIEW] diagnostic"
      );
      assert(
        mock._state.statusBarItems[0].text.includes("Review") && !mock._state.statusBarItems[0].text.includes("Clean"),
        `Mid-scan dirty status bar must say Review: ${mock._state.statusBarItems[0].text}`
      );
    } finally {
      scannerMod.runSolGuardScan = origRunScan;
    }

    // 12l-4. Non-dirty open buffer diverging from clean disk after auditDocument -> preserves findings + REVIEW
    const divergedDoc = makeTextDocument(dirtyFileA, mock.Uri, mock.Position, mock.Range, {
      version: 8,
      isDirty: false,
      text: vulnSrc,
    });
    mock.workspace.textDocuments = [divergedDoc];
    mock.window.activeTextEditor = { document: divergedDoc };
    await api.auditDocument(divergedDoc);
    const divergedRep = await api.auditWorkspace();
    assert(divergedRep && divergedRep.grade === "REVIEW" && divergedRep.security_score === null, "Buffer-vs-disk mismatch must force REVIEW");
    const divDiags = mock._state.diagnosticMap.get(dirtyFileA) || [];
    assert(divDiags.some((d) => d.code === "SOL-REVIEW"), "Buffer-vs-disk mismatch must add [REVIEW] diagnostic");
    assert((api.findingsStore.get(dirtyFileA) || []).length >= 3, "Buffer-vs-disk mismatch must preserve matching prior findings");

    // 12l-5. Unsaved dirty Cargo.toml forces REVIEW in both auditDocument and auditWorkspace
    const dirtyCargoPath = path.join(dirtyWsA, "Cargo.toml");
    fs.writeFileSync(dirtyCargoPath, '[package]\nname = "v"\nversion = "0.1.0"\n', "utf-8");
    const dirtyCargoDoc = {
      uri: mock.Uri.file(dirtyCargoPath),
      fileName: dirtyCargoPath,
      languageId: "toml",
      version: 2,
      isDirty: true,
      lineCount: 4,
      lineAt: (i) => ({ lineNumber: i, text: "", range: new mock.Range(i, 0, i, 0) }),
      getText: () => '[profile.release]\noverflow-checks = true\n',
    };
    const cleanDocWithDirtyCargo = makeTextDocument(dirtyFileA, mock.Uri, mock.Position, mock.Range, {
      version: 9,
      isDirty: false,
      text: secureSrc,
    });
    mock.workspace.textDocuments = [cleanDocWithDirtyCargo, dirtyCargoDoc];
    mock.window.activeTextEditor = { document: cleanDocWithDirtyCargo };
    const docCargoRep = await api.auditDocument(cleanDocWithDirtyCargo);
    assert(docCargoRep && docCargoRep.grade === "REVIEW" && docCargoRep.security_score === null, "Dirty Cargo.toml must force REVIEW in auditDocument");
    const wsCargoRep = await api.auditWorkspace();
    assert(wsCargoRep && wsCargoRep.grade === "REVIEW" && wsCargoRep.security_score === null, "Dirty Cargo.toml must force REVIEW in auditWorkspace");
    assert(
      (mock._state.diagnosticMap.get(dirtyCargoPath) || []).some((d) => d.code === "SOL-REVIEW"),
      "Dirty Cargo.toml must surface [REVIEW] diagnostic"
    );

    // 12l-6. Closing a git:// diff document must NOT wipe diagnostics of the open file:// document
    const openFileDoc = makeTextDocument(dirtyFileA, mock.Uri, mock.Position, mock.Range, {
      version: 10,
      isDirty: true,
      text: vulnSrc,
    });
    mock.workspace.textDocuments = [openFileDoc];
    mock.window.activeTextEditor = { document: openFileDoc };
    await api.auditDocument(openFileDoc);
    const beforeGitClose = (mock._state.diagnosticMap.get(dirtyFileA) || []).length;
    assert(beforeGitClose >= 3);
    const gitDiffDoc = {
      ...openFileDoc,
      uri: new mock.Uri(dirtyFileA, "git"),
      isDirty: false,
    };
    for (const listener of mock._state.closeListeners) {
      listener(gitDiffDoc);
    }
    assert.strictEqual((mock._state.diagnosticMap.get(dirtyFileA) || []).length, beforeGitClose, "Closing git:// diff tab must not delete file:// diagnostics");
    assert((api.findingsStore.get(dirtyFileA) || []).length >= 3, "Closing git:// diff tab must not delete file:// findingsStore");

    // 12l-7. Minimal host fallback (dirty auditDocument without workspace.textDocuments) + save cleanup
    mock.workspace.textDocuments = [];
    mock.window.activeTextEditor = undefined;
    const fallbackWsRep = await api.auditWorkspace();
    assert(fallbackWsRep && fallbackWsRep.total_findings >= 3, "Prior dirty auditDocument snapshot must survive workspace scan even when textDocuments is empty");
    assert((mock._state.diagnosticMap.get(dirtyFileA) || []).length >= 3);
    // Firing onDidSaveTextDocument clears dirty flag; subsequent workspace scan clears diagnostics once disk is clean
    const savedCleanDoc = makeTextDocument(dirtyFileA, mock.Uri, mock.Position, mock.Range, {
      version: 11,
      isDirty: false,
      text: secureSrc,
    });
    for (const listener of mock._state.saveListeners) {
      listener(savedCleanDoc);
    }
    const postSaveWsRep = await api.auditWorkspace();
    assert(postSaveWsRep && postSaveWsRep.total_findings === 0 && postSaveWsRep.security_score === 100, `Saved clean file should audit 100/100: ${JSON.stringify(postSaveWsRep)}`);
    assert.strictEqual(mock._state.diagnosticMap.has(dirtyFileA), false, "Saved clean file diagnostics should clear cleanly");
  } finally {
    scannerMod.runSolGuardScan = origRunScan;
    mock._state.setWarningChoice(undefined);
    await new Promise((resolve) => dirtyGpuServer.close(resolve));
  }

  mock.workspace.getConfiguration = savedCfgForB1;
  mock.workspace.workspaceFolders = savedWsFolders;
  mock.workspace.textDocuments = [vulnDoc];
  mock.window.activeTextEditor = { document: vulnDoc };

  // 13. Verify simplified zero-cliDir Rust engine auto-discovery (solguard.rustBin, ~/.cargo/bin, workspace)
  const fakeHome = path.join(tmpDir, "fake-home");
  const fakeCargoBin = path.join(fakeHome, ".cargo", "bin");
  const fakeCustomDir = path.join(tmpDir, "custom-bin");
  const fakeWs = path.join(tmpDir, "ws-with-rust");
  const fakeWsRel = path.join(fakeWs, "rust_engine", "target", "release");
  fs.mkdirSync(fakeCargoBin, { recursive: true });
  fs.mkdirSync(fakeCustomDir, { recursive: true });
  fs.mkdirSync(fakeWsRel, { recursive: true });
  const cargoAst = path.join(fakeCargoBin, "solguard-ast");
  const customAst = path.join(fakeCustomDir, "solguard-ast");
  const wsAst = path.join(fakeWsRel, "solguard-ast");
  for (const p of [cargoAst, customAst, wsAst]) {
    fs.writeFileSync(p, "#!/bin/sh\nexit 0\n", "utf-8");
    fs.chmodSync(p, 0o755);
  }
  const cleanEnv = { HOME: fakeHome, PATH: "" };
  assert.strictEqual(
    scannerMod.resolveRustEngineBin(customAst, tmpDir, tmpDir, fakeWs, cleanEnv),
    customAst,
    "Explicit solguard.rustBin must win without solguard.cliDir"
  );
  assert.strictEqual(
    scannerMod.resolveRustEngineBin("", tmpDir, tmpDir, fakeWs, cleanEnv),
    wsAst,
    "Workspace rust_engine build must be discovered without solguard.cliDir"
  );
  assert.strictEqual(
    scannerMod.resolveRustEngineBin("", tmpDir, tmpDir, tmpDir, cleanEnv),
    cargoAst,
    "~/.cargo/bin/solguard-ast must be discovered even when GUI VS Code has empty PATH"
  );
  assert(mock._state.registeredCommands.has("solguard.selectEngine"), "Expected solguard.selectEngine command");

  mock.workspace.getConfiguration = () => ({
    get: (key, defaultValue) => key === "auditOnSave" ? false : defaultValue,
  });
  const disabled = ext.activate({ subscriptions: [], extensionPath: EXT_ROOT });
  assert(mock._state.statusBarItems.at(-1).text.includes("Ready"), "Disabled startup audit must stay idle");
  assert.strictEqual(disabled.findingsStore.size, 0);
  fs.rmSync(tmpDir, { recursive: true, force: true });
  console.log(
    `VSCODE_EXTENSION_TEST PASS: engine=${vulnReport.engine || "unknown"} rust_syn=${rustSynReport.engine} vuln_findings=${vulnReport.total_findings} rules=[${[...ruleIds].join(",")}] quickfix=OK(SOL-001,SOL-002,SOL-003,SOL-011,SOL-013) gpu_webview=OK rust_autodiscover=OK startup_scan=OK hover_target=OK dirty_buffer=OK diff_preview=OK secure=100/100`
  );
}

run().catch((err) => {
  console.error("VSCODE_EXTENSION_TEST FAIL:", err);
  process.exit(1);
});
