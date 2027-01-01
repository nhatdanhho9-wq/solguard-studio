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
const vscode = __importStar(require("vscode"));
class SolGuardCodeActionProvider {
    store;
    static providedCodeActionKinds = [vscode.CodeActionKind.QuickFix];
    constructor(store) {
        this.store = store;
    }
    provideCodeActions(document, range, context) {
        const findings = this.store.get(document.uri.fsPath) || [];
        if (!findings.length) {
            return [];
        }
        // A selection ending at column zero excludes the next line.
        const endLine = range.end.line > range.start.line && range.end.character === 0
            ? range.end.line - 1 : range.end.line;
        const actions = [];
        for (const finding of findings) {
            const findingLine0 = Math.max(0, finding.line - 1);
            if (findingLine0 < range.start.line || findingLine0 > endLine) {
                continue;
            }
            const patch = finding.patch;
            if (patch && patch.patched_lines.length > 0) {
                const startLine0 = Math.max(0, Math.min(document.lineCount - 1, patch.start_line - 1));
                const endLine0 = Math.max(startLine0, Math.min(document.lineCount - 1, patch.end_line - 1));
                const replaceRange = new vscode.Range(document.lineAt(startLine0).range.start, document.lineAt(endLine0).range.end);
                const quickFix = new vscode.CodeAction(`SolGuard Quick Fix [${finding.rule_id}]: ${patch.summary}`, vscode.CodeActionKind.QuickFix);
                const edit = new vscode.WorkspaceEdit();
                edit.replace(document.uri, replaceRange, patch.patched_lines.join("\n"));
                quickFix.edit = edit;
                quickFix.isPreferred = patch.confidence === "high";
                quickFix.diagnostics = context.diagnostics.filter((d) => {
                    const code = typeof d.code === "object" && d.code !== null ? String(d.code.value) : String(d.code || "");
                    return code === finding.rule_id && d.range.start.line === findingLine0;
                });
                actions.push(quickFix);
                const diffAction = new vscode.CodeAction(`SolGuard: Preview Unified Diff [${finding.rule_id}]`, vscode.CodeActionKind.QuickFix);
                diffAction.command = {
                    title: "Preview Unified Diff",
                    command: "solguard.previewFixDiff",
                    arguments: [finding],
                };
                actions.push(diffAction);
            }
            const aiAction = new vscode.CodeAction(`SolGuard: Local GPU AI Triage [${finding.rule_id}] ($0)`, vscode.CodeActionKind.QuickFix);
            aiAction.command = {
                title: "Local GPU AI Triage",
                command: "solguard.aiTriageFinding",
                arguments: [finding, document.uri.fsPath],
            };
            actions.push(aiAction);
        }
        return actions;
    }
}
exports.SolGuardCodeActionProvider = SolGuardCodeActionProvider;
//# sourceMappingURL=codeActions.js.map