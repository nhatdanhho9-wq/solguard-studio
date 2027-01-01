"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.findingsToDiagnostics = findingsToDiagnostics;
exports.activate = activate;
exports.deactivate = deactivate;
const fs = __importStar(require("fs"));
const path = __importStar(require("path"));
const vscode = __importStar(require("vscode"));
const codeActions_1 = require("./codeActions");
const hover_1 = require("./hover");
const scanner_1 = require("./scanner");
function mapSeverity(sev) {
    switch (sev.toUpperCase()) {
        case "CRITICAL":
        case "HIGH":
            return vscode.DiagnosticSeverity.Error;
        case "MEDIUM":
            return vscode.DiagnosticSeverity.Warning;
        default:
            return vscode.DiagnosticSeverity.Information;
    }
}
function findingsToDiagnostics(document, findings) {
    return findings.map((f) => {
        const lineIdx = Math.max(0, Math.min(document.lineCount - 1, (f.line || 1) - 1));
        const lineRange = document.lineAt(lineIdx).range;
        const diag = new vscode.Diagnostic(lineRange, `[${f.severity}] ${f.title} — ${f.fix}`, mapSeverity(f.severity));
        diag.source = "SolGuard";
        diag.code = {
            value: f.rule_id,
            target: vscode.Uri.parse(`https://github.com/nhatdanhho9-wq/solguard-studio#${f.rule_id.toLowerCase()}`),
        };
        return diag;
    });
}
function activate(context) {
    const diagnostics = vscode.languages.createDiagnosticCollection("solguard");
    const output = vscode.window.createOutputChannel("SolGuard Studio");
    const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
    statusBar.command = "solguard.auditActiveFile";
    statusBar.text = "$(shield) SolGuard: Ready";
    statusBar.tooltip = "Click to run SolGuard static security audit on the active Anchor file";
    statusBar.show();
    const findingsStore = new Map();
    const getConfig = () => {
        const cfg = vscode.workspace.getConfiguration("solguard");
        const wsRoot = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
        return {
            pythonPath: cfg.get("pythonPath", "python3"),
            solguardDir: (0, scanner_1.resolveSolGuardDir)(cfg.get("cliDir", ""), context.extensionPath, wsRoot),
            auditOnSave: cfg.get("auditOnSave", true),
            engine: cfg.get("engine", "auto"),
            gpuTriageUrl: cfg.get("gpuTriageUrl", "http://127.0.0.1:8100"),
        };
    };
    // Only the newest scan of an open file may update Problems.
    const pending = new Map();
    const auditDocument = async (doc) => {
        if (doc.languageId !== "rust" && !doc.fileName.endsWith(".rs")) {
            return undefined;
        }
        const cfg = getConfig();
        const request = Symbol();
        pending.set(doc.uri.fsPath, request);
        statusBar.text = "$(sync~spin) SolGuard: Auditing...";
        try {
            const liveBuffer = doc.isDirty ? doc.getText() : undefined;
            const report = await (0, scanner_1.runSolGuardScan)(doc.uri.fsPath, cfg.pythonPath, cfg.solguardDir, cfg.engine, liveBuffer);
            if (pending.get(doc.uri.fsPath) !== request)
                return undefined;
            findingsStore.set(doc.uri.fsPath, report.findings);
            diagnostics.set(doc.uri, findingsToDiagnostics(doc, report.findings));
            const issueLabel = report.total_findings === 0 ? "Clean" : `${report.total_findings} issue(s)`;
            const engineLabel = (report.engine || "").includes("rust") ? "Rust syn" : "Python";
            statusBar.text = `$(shield) SolGuard: ${report.security_score}/100 (${report.grade}) · ${issueLabel}`;
            statusBar.tooltip = `Engine: ${engineLabel} (${report.engine || "python-stdlib"}) · Click to re-audit`;
            output.appendLine(`[SolGuard:${engineLabel}] Audited ${path.basename(doc.fileName)}: score=${report.security_score}/100 findings=${report.total_findings}`);
            return report;
        }
        catch (err) {
            if (pending.get(doc.uri.fsPath) !== request)
                return undefined;
            const msg = err instanceof Error ? err.message : String(err);
            statusBar.text = "$(warning) SolGuard: Error";
            output.appendLine(`[SolGuard Error] ${msg}`);
            return undefined;
        }
    };
    const auditWorkspace = async () => {
        const wsRoot = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
        if (!wsRoot) {
            await vscode.window.showWarningMessage("SolGuard: Open a Solana/Anchor workspace first.");
            return;
        }
        const cfg = getConfig();
        statusBar.text = "$(sync~spin) SolGuard: Scanning workspace...";
        try {
            const report = await (0, scanner_1.runSolGuardScan)(wsRoot, cfg.pythonPath, cfg.solguardDir, cfg.engine);
            diagnostics.clear();
            findingsStore.clear();
            const byFile = new Map();
            for (const f of report.findings) {
                const abs = path.isAbsolute(f.file) ? f.file : path.join(wsRoot, f.file);
                const list = byFile.get(abs) || [];
                list.push(f);
                byFile.set(abs, list);
            }
            for (const [absPath, items] of byFile.entries()) {
                findingsStore.set(absPath, items);
                const uri = vscode.Uri.file(absPath);
                const diags = items.map((f) => {
                    const lineIdx = Math.max(0, (f.line || 1) - 1);
                    const d = new vscode.Diagnostic(new vscode.Range(lineIdx, 0, lineIdx, 120), `[${f.severity}] ${f.title} — ${f.fix}`, mapSeverity(f.severity));
                    d.source = "SolGuard";
                    d.code = f.rule_id;
                    return d;
                });
                diagnostics.set(uri, diags);
            }
            statusBar.text = `$(shield) SolGuard Workspace: ${report.security_score}/100 (${report.total_findings} issues)`;
            await vscode.window.showInformationMessage(`SolGuard scanned ${report.files_scanned.length} Rust files: score ${report.security_score}/100 (${report.total_findings} findings).`);
        }
        catch (err) {
            await vscode.window.showErrorMessage(`SolGuard workspace audit failed: ${String(err)}`);
        }
    };
    const previewFixDiff = async (findingArg) => {
        let finding = findingArg;
        if (!finding && vscode.window.activeTextEditor) {
            const editor = vscode.window.activeTextEditor;
            const list = findingsStore.get(editor.document.uri.fsPath) || [];
            const curLine = editor.selection.active.line + 1;
            finding = list.find((f) => f.line === curLine) || list[0];
        }
        if (!finding || !finding.patch) {
            await vscode.window.showInformationMessage("SolGuard: No patch preview available at cursor.");
            return;
        }
        const content = [
            `# SolGuard Unified Rust Patch Preview — ${finding.rule_id} (${finding.severity})`,
            `# File: ${finding.file}:${finding.line}`,
            `# Summary: ${finding.patch.summary}`,
            "",
            finding.patch.unified_diff || "# No diff generated.",
        ].join("\n");
        const doc = await vscode.workspace.openTextDocument({ content, language: "diff" });
        await vscode.window.showTextDocument(doc, { preview: true });
    };
    const aiTriageFinding = async (findingArg, filePathArg) => {
        const editor = vscode.window.activeTextEditor;
        const fsPath = filePathArg || editor?.document.uri.fsPath || "";
        const finding = findingArg || (findingsStore.get(fsPath) || [])[0];
        if (!finding) {
            await vscode.window.showInformationMessage("SolGuard: Audit a Rust file first to select a finding.");
            return;
        }
        const cfg = getConfig();
        let ctxText = "";
        if (fsPath && fs.existsSync(fsPath)) {
            const lines = fs.readFileSync(fsPath, "utf-8").split(/\r?\n/);
            const s = Math.max(0, finding.line - 13);
            const e = Math.min(lines.length, finding.line + 12);
            ctxText = lines.slice(s, e).map((l, idx) => `${s + idx + 1} | ${l}`).join("\n");
        }
        try {
            const res = await (0, scanner_1.requestGpuTriage)(cfg.gpuTriageUrl, finding, ctxText);
            const md = [
                `# SolGuard Local GPU AI Triage — ${finding.rule_id}`,
                "",
                `- **Verdict:** \`${String(res.triage_verdict || "UNKNOWN")}\` (confidence: \`${String(res.confidence || "?")}\`)`,
                `- **Model:** \`${String(res.model || "local-gpu")}\` · **Cost:** \`$0.00\` · **Latency:** \`${String(res.latency_ms || 0)} ms\``,
                `- **Note:** ${String(res.disclaimer || "Opt-in local GPU layer; deterministic engine untouched.")}`,
                "",
                `## Risk Summary`,
                String(res.risk_summary || finding.root_cause),
                "",
                `## Recommended Anchor Rust Fix`,
                "```rust",
                String(res.recommended_rust_fix || finding.fix),
                "```",
            ].join("\n");
            const doc = await vscode.workspace.openTextDocument({ content: md, language: "markdown" });
            await vscode.window.showTextDocument(doc, { preview: true });
        }
        catch (err) {
            await vscode.window.showWarningMessage(`SolGuard Local GPU Triage unavailable (${String(err)}). Deterministic diagnostics remain active.`);
        }
    };
    context.subscriptions.push(diagnostics, output, statusBar, vscode.languages.registerCodeActionsProvider({ language: "rust" }, new codeActions_1.SolGuardCodeActionProvider(findingsStore), { providedCodeActionKinds: codeActions_1.SolGuardCodeActionProvider.providedCodeActionKinds }), vscode.languages.registerHoverProvider({ language: "rust" }, new hover_1.SolGuardHoverProvider(findingsStore)), vscode.commands.registerCommand("solguard.auditActiveFile", async () => {
        if (vscode.window.activeTextEditor) {
            await auditDocument(vscode.window.activeTextEditor.document);
        }
    }), vscode.commands.registerCommand("solguard.auditWorkspace", auditWorkspace), vscode.commands.registerCommand("solguard.previewFixDiff", previewFixDiff), vscode.commands.registerCommand("solguard.aiTriageFinding", aiTriageFinding), vscode.workspace.onDidOpenTextDocument((doc) => {
        if (getConfig().auditOnSave) {
            void auditDocument(doc);
        }
    }), vscode.workspace.onDidSaveTextDocument((doc) => {
        if (getConfig().auditOnSave) {
            void auditDocument(doc);
        }
    }), vscode.workspace.onDidCloseTextDocument((doc) => {
        pending.delete(doc.uri.fsPath);
        diagnostics.delete(doc.uri);
        findingsStore.delete(doc.uri.fsPath);
    }));
    // onLanguage:rust can fire after VS Code has already opened the first file.
    if (getConfig().auditOnSave) {
        for (const doc of vscode.workspace.textDocuments) {
            if (doc.uri.scheme === "file")
                void auditDocument(doc);
        }
    }
    return { auditDocument, findingsStore };
}
function deactivate() {
    // Subscriptions are disposed automatically by VS Code.
}
//# sourceMappingURL=extension.js.map