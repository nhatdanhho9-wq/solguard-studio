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
exports.dedentLines = dedentLines;
exports.isCompilableRustSnippet = isCompilableRustSnippet;
exports.extractCompilableRustFix = extractCompilableRustFix;
exports.formatGpuTriageMarkdown = formatGpuTriageMarkdown;
exports.renderGpuTriageHtml = renderGpuTriageHtml;
exports.formatGpuOfflineMessage = formatGpuOfflineMessage;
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
function dedentLines(text) {
    const rawLines = text.replace(/\r\n/g, "\n").split("\n");
    while (rawLines.length > 0 && rawLines[0].trim() === "")
        rawLines.shift();
    while (rawLines.length > 0 && rawLines[rawLines.length - 1].trim() === "")
        rawLines.pop();
    if (!rawLines.length)
        return "";
    let minIndent = Infinity;
    for (const line of rawLines) {
        if (line.trim() === "")
            continue;
        const match = line.match(/^[ \t]*/);
        const indent = match ? match[0].length : 0;
        if (indent < minIndent)
            minIndent = indent;
    }
    if (!Number.isFinite(minIndent) || minIndent <= 0) {
        return rawLines.join("\n");
    }
    return rawLines.map((line) => (line.trim() === "" ? "" : line.slice(minIndent))).join("\n");
}
function isCompilableRustSnippet(candidate) {
    const trimmed = dedentLines(candidate);
    if (!trimmed)
        return false;
    // Backticks are Markdown inline code delimiters and illegal Rust syntax.
    if (trimmed.includes("`"))
        return false;
    const codeLines = trimmed
        .split("\n")
        .map((line) => line.trim())
        .filter((line) => line.length > 0 && !line.startsWith("//"));
    if (!codeLines.length)
        return false;
    const first = codeLines[0];
    const isRustUseStmt = /^use\s+[a-zA-Z_][a-zA-Z0-9_]*::/.test(first);
    if (!isRustUseStmt &&
        /^(?:Use|Add|Ensure|Replace|Set|Verify|Check|Upgrade|Never|Always|Avoid|Consider|Update|Make\s+sure|You\s+should|To\s+fix|Wrap|Convert|Change|Enforce|Require|Insert|Apply|Enable|Switch)\b/i.test(first)) {
        return false;
    }
    const joined = codeLines.join("\n");
    if (/\b(?:and\s+set|in\s+Cargo\.toml|should\s+be|instead\s+of|to\s+prevent|make\s+sure)\b/i.test(joined)) {
        return false;
    }
    // Require clear Rust syntax signals so plain English sentences never enter a ```rust block.
    return /(;|#\[|::|\blet\b|\bpub\b|\bfn\b|\bstruct\b|\bimpl\b|\breturn\b|\brequire!\b|\bchecked_(?:add|sub|mul|div)\b|=>|->|\.(?:ok_or|unwrap|key)\()/.test(joined);
}
function extractCompilableRustFix(rawFix, finding) {
    const raw = typeof rawFix === "string" ? rawFix.trim() : "";
    const fenceMatch = raw.match(/```(?:rust|rs)?\s*\n([\s\S]*?)```/i);
    if (fenceMatch) {
        const fencedCode = dedentLines(fenceMatch[1]);
        const outside = raw.replace(fenceMatch[0], "").trim();
        if (isCompilableRustSnippet(fencedCode)) {
            return { rustCode: fencedCode, aiGuidance: outside || null };
        }
    }
    if (raw && isCompilableRustSnippet(raw)) {
        return { rustCode: dedentLines(raw), aiGuidance: null };
    }
    const cleanedGuidance = raw
        .replace(/```(?:rust|rs)?\s*\n?/gi, "")
        .replace(/```/g, "")
        .trim();
    const aiGuidance = cleanedGuidance || null;
    if (finding.patch && Array.isArray(finding.patch.patched_lines) && finding.patch.patched_lines.length > 0) {
        const deterministicPatch = dedentLines(finding.patch.patched_lines.join("\n"));
        if (isCompilableRustSnippet(deterministicPatch)) {
            return { rustCode: deterministicPatch, aiGuidance };
        }
    }
    return { rustCode: null, aiGuidance: aiGuidance || finding.fix || null };
}
function getGpuName(res) {
    const gpu = res.gpu;
    if (gpu && typeof gpu === "object" && !Array.isArray(gpu)) {
        const name = gpu.gpu_name;
        if (typeof name === "string" && name.trim())
            return name.trim();
    }
    return "";
}
function getExploitSteps(res) {
    if (!Array.isArray(res.exploit_path_steps))
        return [];
    return res.exploit_path_steps
        .map((step) => (typeof step === "string" ? step.trim() : ""))
        .filter((step) => step.length > 0);
}
function formatGpuTriageMarkdown(finding, res) {
    const verdict = String(res.triage_verdict || "UNKNOWN").trim();
    const confidence = res.confidence !== undefined && res.confidence !== null ? String(res.confidence) : "?";
    const model = String(res.model || "local-gpu").trim();
    const latency = res.latency_ms !== undefined && res.latency_ms !== null ? String(res.latency_ms) : "0";
    const gpuName = getGpuName(res);
    const disclaimer = String(res.disclaimer || "Opt-in local GPU layer; deterministic engine untouched.").trim();
    const riskSummary = String(res.risk_summary || finding.root_cause || "").trim();
    const fixExplanation = typeof res.fix_explanation === "string" ? res.fix_explanation.trim() : "";
    const exploitSteps = getExploitSteps(res);
    const { rustCode, aiGuidance } = extractCompilableRustFix(res.recommended_rust_fix, finding);
    const lines = [
        `# SolGuard Local GPU AI Triage — ${finding.rule_id}`,
        "",
        `- **Target:** \`${path.basename(finding.file)}:${finding.line}\``,
        `- **Verdict:** \`${verdict}\` (confidence: \`${confidence}\`)`,
        `- **Model:** \`${model}\`${gpuName ? ` · **GPU:** \`${gpuName}\`` : ""} · **Cost:** \`$0.00\` · **Latency:** \`${latency} ms\``,
        `- **Note:** ${disclaimer}`,
        "",
        "## Risk Summary",
        riskSummary,
    ];
    if (exploitSteps.length > 0) {
        lines.push("", "## Exploit Path");
        exploitSteps.forEach((step, idx) => {
            lines.push(`${idx + 1}. ${step}`);
        });
    }
    if (aiGuidance || fixExplanation) {
        lines.push("", "## AI Fix Guidance");
        if (aiGuidance)
            lines.push(aiGuidance);
        if (fixExplanation && fixExplanation !== aiGuidance) {
            if (aiGuidance)
                lines.push("");
            lines.push(fixExplanation);
        }
    }
    if (rustCode) {
        lines.push("", "## Recommended Anchor Rust Fix", "```rust", rustCode, "```");
    }
    return lines.join("\n");
}
function escapeHtml(value) {
    return value
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}
function renderInlineMarkdown(value) {
    const escaped = escapeHtml(value);
    return escaped
        .replace(/`([^`]+)`/g, "<code>$1</code>")
        .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
}
function renderGpuTriageHtml(finding, res) {
    const verdict = String(res.triage_verdict || "UNKNOWN").trim();
    const confidence = res.confidence !== undefined && res.confidence !== null ? String(res.confidence) : "?";
    const model = String(res.model || "local-gpu").trim();
    const latency = res.latency_ms !== undefined && res.latency_ms !== null ? String(res.latency_ms) : "0";
    const gpuName = getGpuName(res) || "Local GPU";
    const disclaimer = String(res.disclaimer || "Opt-in local GPU layer; deterministic engine untouched.").trim();
    const riskSummary = String(res.risk_summary || finding.root_cause || "").trim();
    const fixExplanation = typeof res.fix_explanation === "string" ? res.fix_explanation.trim() : "";
    const exploitSteps = getExploitSteps(res);
    const { rustCode, aiGuidance } = extractCompilableRustFix(res.recommended_rust_fix, finding);
    const targetLabel = `${path.basename(finding.file)}:${finding.line}`;
    const verdictClass = verdict === "TRUE_POSITIVE"
        ? "badge-danger"
        : verdict === "LIKELY_FALSE_POSITIVE"
            ? "badge-safe"
            : "badge-warn";
    const exploitSection = exploitSteps.length > 0
        ? `<section class="card">
          <h2>Exploit Path</h2>
          <ol class="steps">${exploitSteps.map((step) => `<li>${renderInlineMarkdown(step)}</li>`).join("")}</ol>
        </section>`
        : "";
    const guidanceParts = [];
    if (aiGuidance)
        guidanceParts.push(`<p>${renderInlineMarkdown(aiGuidance)}</p>`);
    if (fixExplanation && fixExplanation !== aiGuidance) {
        guidanceParts.push(`<p class="muted">${renderInlineMarkdown(fixExplanation)}</p>`);
    }
    const guidanceSection = guidanceParts.length > 0
        ? `<section class="card">
          <h2>AI Fix Guidance</h2>
          ${guidanceParts.join("\n")}
        </section>`
        : "";
    const rustSection = rustCode
        ? `<section class="card code-card">
        <div class="section-head">
          <h2>Recommended Anchor Rust Fix</h2>
          <span class="lang-tag">Rust · Copy-paste ready</span>
        </div>
        <pre class="rust-code" data-lang="rust"><code>${escapeHtml(rustCode)}</code></pre>
      </section>`
        : "";
    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">
<title>SolGuard Local GPU AI Triage — ${escapeHtml(finding.rule_id)}</title>
<style>
  :root {
    color-scheme: dark light;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 20px 26px 28px;
    font-family: var(--vscode-font-family, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif);
    font-size: 14px;
    line-height: 1.55;
    color: var(--vscode-editor-foreground, #e5e7eb);
    background: var(--vscode-editor-background, #1e1e1e);
    max-width: 1180px;
  }
  header {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    justify-content: space-between;
    gap: 10px;
    padding-bottom: 12px;
    border-bottom: 1px solid var(--vscode-panel-border, rgba(255,255,255,0.14));
    margin-bottom: 14px;
  }
  h1 {
    margin: 0;
    font-size: 20px;
    font-weight: 600;
    letter-spacing: -0.01em;
  }
  .target-chip {
    font-family: var(--vscode-editor-font-family, ui-monospace, SFMono-Regular, Menlo, monospace);
    font-size: 12.5px;
    padding: 3px 9px;
    border-radius: 999px;
    background: var(--vscode-badge-background, rgba(96, 165, 250, 0.16));
    color: var(--vscode-badge-foreground, #dbeafe);
  }
  .meta-bar {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-bottom: 16px;
  }
  .meta-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 5px 10px;
    border-radius: 6px;
    font-size: 12.5px;
    background: var(--vscode-textBlockQuote-background, rgba(255,255,255,0.05));
    border: 1px solid var(--vscode-panel-border, rgba(255,255,255,0.12));
  }
  .meta-label {
    opacity: 0.72;
    font-weight: 600;
  }
  .meta-value {
    font-family: var(--vscode-editor-font-family, ui-monospace, SFMono-Regular, Menlo, monospace);
  }
  .badge-danger {
    border-color: rgba(248, 113, 113, 0.55);
    background: rgba(248, 113, 113, 0.14);
  }
  .badge-safe {
    border-color: rgba(52, 211, 153, 0.55);
    background: rgba(52, 211, 153, 0.14);
  }
  .badge-warn {
    border-color: rgba(251, 191, 36, 0.55);
    background: rgba(251, 191, 36, 0.14);
  }
  .card {
    padding: 14px 16px;
    margin-bottom: 12px;
    border-radius: 8px;
    background: var(--vscode-sideBar-background, rgba(255,255,255,0.03));
    border: 1px solid var(--vscode-panel-border, rgba(255,255,255,0.12));
  }
  .section-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 8px;
  }
  h2 {
    margin: 0 0 8px;
    font-size: 14.5px;
    font-weight: 600;
    letter-spacing: 0.01em;
  }
  .section-head h2 {
    margin: 0;
  }
  .lang-tag {
    font-size: 11.5px;
    padding: 2px 8px;
    border-radius: 999px;
    background: rgba(52, 211, 153, 0.15);
    border: 1px solid rgba(52, 211, 153, 0.45);
    color: #a7f3d0;
    font-weight: 600;
  }
  p {
    margin: 0 0 8px;
  }
  p:last-child {
    margin-bottom: 0;
  }
  p.muted {
    opacity: 0.85;
  }
  code {
    font-family: var(--vscode-editor-font-family, ui-monospace, SFMono-Regular, Menlo, monospace);
    font-size: 12.5px;
    padding: 1px 5px;
    border-radius: 4px;
    color: var(--vscode-textPreformat-foreground, #f3f4f6);
    background: var(--vscode-textCodeBlock-background, rgba(255,255,255,0.09));
  }
  ol.steps {
    margin: 0;
    padding-left: 20px;
  }
  ol.steps li {
    margin-bottom: 6px;
  }
  ol.steps li:last-child {
    margin-bottom: 0;
  }
  pre.rust-code {
    margin: 0;
    padding: 12px 14px;
    border-radius: 6px;
    overflow-x: auto;
    background: var(--vscode-textCodeBlock-background, #141414);
    border: 1px solid var(--vscode-panel-border, rgba(255,255,255,0.16));
    font-family: var(--vscode-editor-font-family, ui-monospace, SFMono-Regular, Menlo, monospace);
    font-size: 13px;
    line-height: 1.5;
  }
  pre.rust-code code {
    padding: 0;
    background: transparent;
    color: var(--vscode-editor-foreground, #f3f4f6);
    font-size: inherit;
    white-space: pre;
  }
  footer.note {
    margin-top: 12px;
    font-size: 12px;
    opacity: 0.78;
  }
</style>
</head>
<body>
  <header>
    <h1>SolGuard Local GPU AI Triage — ${escapeHtml(finding.rule_id)}</h1>
    <span class="target-chip">${escapeHtml(targetLabel)}</span>
  </header>
  <div class="meta-bar">
    <span class="meta-pill ${verdictClass}"><span class="meta-label">Verdict</span><span class="meta-value">${escapeHtml(verdict)}</span></span>
    <span class="meta-pill"><span class="meta-label">Confidence</span><span class="meta-value">${escapeHtml(confidence)}</span></span>
    <span class="meta-pill"><span class="meta-label">Model</span><span class="meta-value">${escapeHtml(model)}</span></span>
    <span class="meta-pill"><span class="meta-label">GPU</span><span class="meta-value">${escapeHtml(gpuName)}</span></span>
    <span class="meta-pill"><span class="meta-label">Cost</span><span class="meta-value">$0.00</span></span>
    <span class="meta-pill"><span class="meta-label">Latency</span><span class="meta-value">${escapeHtml(latency)} ms</span></span>
  </div>
  <section class="card">
    <h2>Risk Summary</h2>
    <p>${renderInlineMarkdown(riskSummary)}</p>
  </section>
  ${exploitSection}
  ${guidanceSection}
  ${rustSection}
  <footer class="note">${escapeHtml(disclaimer)}</footer>
</body>
</html>`;
}
function formatGpuOfflineMessage(baseUrl, err) {
    const raw = err instanceof Error ? err.message : String(err);
    const target = baseUrl.trim() || "http://127.0.0.1:8100";
    if (/ECONNREFUSED|ENOTFOUND|EAI_AGAIN|EHOSTUNREACH|ECONNRESET/i.test(raw)) {
        return `SolGuard Local GPU Triage unavailable at ${target} (service is offline). Start the local RTX 3060 service or configure solguard.gpuTriageUrl in Settings. Deterministic diagnostics remain active.`;
    }
    if (/timed out|ETIMEDOUT/i.test(raw)) {
        return `SolGuard Local GPU Triage unavailable at ${target} (request timed out). Deterministic diagnostics remain active.`;
    }
    const cleanReason = raw.replace(/^Error:\s*/i, "").trim() || "unexpected response";
    return `SolGuard Local GPU Triage unavailable at ${target} (${cleanReason}). Deterministic diagnostics remain active.`;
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
        const solguardDir = (0, scanner_1.resolveSolGuardDir)(cfg.get("cliDir", ""), context.extensionPath, wsRoot);
        const rustBin = (0, scanner_1.resolveRustEngineBin)(cfg.get("rustBin", ""), solguardDir, context.extensionPath, wsRoot);
        return {
            pythonPath: cfg.get("pythonPath", "python3"),
            solguardDir,
            rustBin,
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
            const report = await (0, scanner_1.runSolGuardScan)(doc.uri.fsPath, cfg.pythonPath, cfg.solguardDir, cfg.engine, liveBuffer, cfg.rustBin);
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
            const report = await (0, scanner_1.runSolGuardScan)(wsRoot, cfg.pythonPath, cfg.solguardDir, cfg.engine, undefined, cfg.rustBin);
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
    const selectEngine = async () => {
        if (typeof vscode.window.showQuickPick !== "function") {
            return;
        }
        const cfg = getConfig();
        const detected = cfg.rustBin ? `Detected: ${cfg.rustBin}` : "Not installed yet (auto uses bundled Python)";
        const choice = await vscode.window.showQuickPick([
            {
                label: "auto",
                description: "Recommended · Zero Config",
                detail: `Uses Rust syn 2.0 when solguard-ast is found (${detected}), else bundled Python stdlib.`,
            },
            {
                label: "python",
                description: "Bundled Python stdlib",
                detail: "Works out of the box with Python 3.11+ only (zero Cargo/Rust binary required).",
            },
            {
                label: "rust-syn",
                description: "Require Rust syn 2.0 AST (solguard-ast)",
                detail: detected,
            },
        ], {
            title: "SolGuard: Select Static Analyzer Engine",
            placeHolder: `Current engine: ${cfg.engine}`,
        });
        if (!choice)
            return;
        const wsCfg = vscode.workspace.getConfiguration("solguard");
        if (typeof wsCfg.update === "function") {
            await wsCfg.update("engine", choice.label, vscode.ConfigurationTarget.Global);
        }
        if (vscode.window.activeTextEditor) {
            await auditDocument(vscode.window.activeTextEditor.document);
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
        let fullSource = "";
        if (fsPath && fs.existsSync(fsPath)) {
            fullSource = fs.readFileSync(fsPath, "utf-8");
            const lines = fullSource.split(/\r?\n/);
            const s = Math.max(0, finding.line - 13);
            const e = Math.min(lines.length, finding.line + 12);
            ctxText = lines.slice(s, e).map((l, idx) => `${s + idx + 1} | ${l}`).join("\n");
        }
        try {
            const res = await (0, scanner_1.requestGpuTriage)(cfg.gpuTriageUrl, finding, ctxText, fullSource);
            const md = formatGpuTriageMarkdown(finding, res);
            if (typeof vscode.window.createWebviewPanel === "function") {
                const panel = vscode.window.createWebviewPanel("solguard.gpuTriage", `SolGuard GPU Triage — ${finding.rule_id}`, vscode.ViewColumn.Active, { enableScripts: false, retainContextWhenHidden: true });
                panel.webview.html = renderGpuTriageHtml(finding, res);
            }
            else {
                const doc = await vscode.workspace.openTextDocument({ content: md, language: "markdown" });
                await vscode.window.showTextDocument(doc, { preview: true });
            }
        }
        catch (err) {
            await vscode.window.showWarningMessage(formatGpuOfflineMessage(cfg.gpuTriageUrl, err));
        }
    };
    context.subscriptions.push(diagnostics, output, statusBar, vscode.languages.registerCodeActionsProvider({ language: "rust" }, new codeActions_1.SolGuardCodeActionProvider(findingsStore), { providedCodeActionKinds: codeActions_1.SolGuardCodeActionProvider.providedCodeActionKinds }), vscode.languages.registerHoverProvider({ language: "rust" }, new hover_1.SolGuardHoverProvider(findingsStore)), vscode.commands.registerCommand("solguard.auditActiveFile", async () => {
        if (vscode.window.activeTextEditor) {
            await auditDocument(vscode.window.activeTextEditor.document);
        }
    }), vscode.commands.registerCommand("solguard.auditWorkspace", auditWorkspace), vscode.commands.registerCommand("solguard.selectEngine", selectEngine), vscode.commands.registerCommand("solguard.previewFixDiff", previewFixDiff), vscode.commands.registerCommand("solguard.aiTriageFinding", aiTriageFinding), vscode.workspace.onDidOpenTextDocument((doc) => {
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