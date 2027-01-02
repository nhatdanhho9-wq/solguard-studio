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
exports.SolGuardCodeActionProvider = void 0;
exports.isSnapshotStale = isSnapshotStale;
exports.evaluatePatchFreshness = evaluatePatchFreshness;
const path = __importStar(require("path"));
const vscode = __importStar(require("vscode"));
const scanner_1 = require("./scanner");
function isSnapshotStale(document, snapshot, findingScanSeq) {
    if (!snapshot) {
        if (findingScanSeq !== undefined) {
            return {
                stale: true,
                reason: "Audit snapshot is no longer available for this finding. Save or run SolGuard: Audit Active Anchor File to refresh Quick Fixes.",
            };
        }
        return { stale: false };
    }
    if (findingScanSeq !== undefined &&
        snapshot.scanSeq !== undefined &&
        findingScanSeq !== snapshot.scanSeq) {
        return {
            stale: true,
            reason: "Finding belongs to an older SolGuard audit session. Save or run SolGuard: Audit Active Anchor File to refresh Quick Fixes.",
        };
    }
    if (snapshot.version !== undefined &&
        document.version !== undefined &&
        document.version !== snapshot.version) {
        return {
            stale: true,
            reason: "Document changed since the last SolGuard audit. Save or run SolGuard: Audit Active Anchor File to refresh Quick Fixes.",
        };
    }
    if (typeof document.getText === "function" && document.getText() !== snapshot.text) {
        return {
            stale: true,
            reason: "Document has unsaved edits since the last SolGuard audit. Save or run SolGuard: Audit Active Anchor File to refresh Quick Fixes.",
        };
    }
    return { stale: false };
}
function evaluatePatchFreshness(document, patch, snapshot, findingScanSeq) {
    const docState = isSnapshotStale(document, snapshot, findingScanSeq);
    const startLine0 = patch.start_line - 1;
    const endLine0 = patch.end_line - 1;
    const expectedCount = endLine0 - startLine0 + 1;
    if (!Number.isInteger(patch.start_line) ||
        !Number.isInteger(patch.end_line) ||
        startLine0 < 0 ||
        endLine0 < startLine0 ||
        endLine0 >= document.lineCount) {
        return {
            fresh: false,
            documentStale: docState.stale,
            linesMatch: false,
            reason: docState.reason ||
                "Patch line range no longer fits the current document. Save or run SolGuard: Audit Active Anchor File to refresh Quick Fixes.",
        };
    }
    if (!Array.isArray(patch.original_lines) || patch.original_lines.length !== expectedCount) {
        return {
            fresh: false,
            documentStale: docState.stale,
            linesMatch: false,
            reason: docState.reason ||
                "Patch is missing original_lines verification context. Save or run SolGuard: Audit Active Anchor File to refresh Quick Fixes.",
        };
    }
    for (let offset = 0; offset < patch.original_lines.length; offset += 1) {
        const actualLine = document.lineAt(startLine0 + offset).text.replace(/\r$/, "");
        const expectedLine = String(patch.original_lines[offset]).replace(/\r$/, "");
        if (actualLine !== expectedLine) {
            return {
                fresh: false,
                documentStale: docState.stale,
                linesMatch: false,
                reason: docState.reason ||
                    "Target lines changed since the last SolGuard audit. Save or run SolGuard: Audit Active Anchor File to refresh Quick Fixes.",
            };
        }
    }
    if (docState.stale) {
        return {
            fresh: false,
            documentStale: true,
            linesMatch: true,
            reason: docState.reason,
        };
    }
    return { fresh: true, documentStale: false, linesMatch: true };
}
class SolGuardCodeActionProvider {
    store;
    stateStore;
    getGpuTriageUrl;
    static providedCodeActionKinds = [vscode.CodeActionKind.QuickFix];
    constructor(store, stateStore, getGpuTriageUrl) {
        this.store = store;
        this.stateStore = stateStore;
        this.getGpuTriageUrl = getGpuTriageUrl;
    }
    provideCodeActions(document, range, context) {
        const rawPath = document.uri.fsPath;
        const normPath = path.normalize(path.resolve(rawPath));
        const findings = this.store.get(normPath) || this.store.get(rawPath) || [];
        if (!findings.length) {
            return [];
        }
        const snapshot = this.stateStore?.get(normPath) || this.stateStore?.get(rawPath);
        const configuredGpuUrl = this.getGpuTriageUrl
            ? this.getGpuTriageUrl()
            : vscode.workspace?.getConfiguration?.("solguard")?.get("gpuTriageUrl", "http://127.0.0.1:8100") ??
                "http://127.0.0.1:8100";
        const gpuTarget = (0, scanner_1.describeGpuTriageTarget)(configuredGpuUrl);
        // A selection ending at column zero excludes the next line.
        const endLine = range.end.line > range.start.line && range.end.character === 0
            ? range.end.line - 1
            : range.end.line;
        const actions = [];
        let stalePatchDetected = false;
        for (const finding of findings) {
            const findingLine0 = Math.max(0, finding.line - 1);
            if (findingLine0 < range.start.line || findingLine0 > endLine) {
                continue;
            }
            const matchingDiagnostics = context.diagnostics.filter((d) => {
                const code = typeof d.code === "object" && d.code !== null
                    ? String(d.code.value)
                    : String(d.code || "");
                return code === finding.rule_id && d.range.start.line === findingLine0;
            });
            const patch = finding.patch;
            if (patch && patch.patched_lines.length > 0) {
                const freshness = evaluatePatchFreshness(document, patch, snapshot, finding.scan_seq);
                if (freshness.fresh) {
                    const startLine0 = patch.start_line - 1;
                    const endLine0 = patch.end_line - 1;
                    const replaceRange = new vscode.Range(document.lineAt(startLine0).range.start, document.lineAt(endLine0).range.end);
                    const quickFix = new vscode.CodeAction(`SolGuard Quick Fix [${finding.rule_id}]: ${patch.summary}`, vscode.CodeActionKind.QuickFix);
                    const edit = new vscode.WorkspaceEdit();
                    edit.replace(document.uri, replaceRange, patch.patched_lines.join("\n"));
                    quickFix.edit = edit;
                    quickFix.isPreferred = patch.confidence === "high";
                    quickFix.diagnostics = matchingDiagnostics;
                    actions.push(quickFix);
                }
                else {
                    stalePatchDetected = true;
                    const staleQuickFix = new vscode.CodeAction(`SolGuard Quick Fix [${finding.rule_id}] (Stale — Re-audit Required): ${patch.summary}`, vscode.CodeActionKind.QuickFix);
                    staleQuickFix.disabled = {
                        reason: freshness.reason ||
                            "Document changed since the last SolGuard audit. Save or run SolGuard: Audit Active Anchor File to refresh Quick Fixes.",
                    };
                    staleQuickFix.isPreferred = false;
                    staleQuickFix.diagnostics = matchingDiagnostics;
                    actions.push(staleQuickFix);
                }
                const diffAction = new vscode.CodeAction(`SolGuard: Preview Unified Diff [${finding.rule_id}]`, vscode.CodeActionKind.QuickFix);
                diffAction.command = {
                    title: "Preview Unified Diff",
                    command: "solguard.previewFixDiff",
                    arguments: [finding],
                };
                actions.push(diffAction);
            }
            const actionScanSeq = typeof finding.scan_seq === "number" ? finding.scan_seq : snapshot?.scanSeq;
            const aiAction = new vscode.CodeAction(`SolGuard: ${gpuTarget.actionLabel} [${finding.rule_id}] → ${gpuTarget.hostLabel} (${gpuTarget.scopeShort})`, vscode.CodeActionKind.QuickFix);
            aiAction.command = {
                title: gpuTarget.actionLabel,
                command: "solguard.aiTriageFinding",
                arguments: actionScanSeq !== undefined
                    ? [finding, document.uri.fsPath, actionScanSeq]
                    : [finding, document.uri.fsPath],
            };
            actions.push(aiAction);
        }
        if (stalePatchDetected) {
            const reauditAction = new vscode.CodeAction("SolGuard: Re-audit Active Anchor File (Refresh Stale Quick Fixes)", vscode.CodeActionKind.QuickFix);
            reauditAction.command = {
                title: "Re-audit Active Anchor File",
                command: "solguard.auditActiveFile",
            };
            actions.push(reauditAction);
        }
        return actions;
    }
}
exports.SolGuardCodeActionProvider = SolGuardCodeActionProvider;
//# sourceMappingURL=codeActions.js.map