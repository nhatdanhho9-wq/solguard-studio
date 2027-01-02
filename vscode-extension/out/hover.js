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
exports.SolGuardHoverProvider = void 0;
const path = __importStar(require("path"));
const vscode = __importStar(require("vscode"));
const codeActions_1 = require("./codeActions");
class SolGuardHoverProvider {
    store;
    stateStore;
    constructor(store, stateStore) {
        this.store = store;
        this.stateStore = stateStore;
    }
    provideHover(document, position) {
        const rawPath = document.uri.fsPath;
        const normPath = path.normalize(path.resolve(rawPath));
        const findings = this.store.get(normPath) || this.store.get(rawPath) || [];
        const matching = findings.filter((f) => Math.max(0, f.line - 1) === position.line);
        if (!matching.length) {
            return undefined;
        }
        const snapshot = this.stateStore?.get(normPath) || this.stateStore?.get(rawPath);
        const docStale = (0, codeActions_1.isSnapshotStale)(document, snapshot, matching[0]?.scan_seq);
        const patchStale = matching.some((f) => f.patch && !(0, codeActions_1.evaluatePatchFreshness)(document, f.patch, snapshot, f.scan_seq).fresh);
        const md = new vscode.MarkdownString();
        md.isTrusted = true;
        if (docStale.stale || patchStale) {
            md.appendMarkdown(`> ⚠️ **Stale audit (document edited since last scan):** Save or run **SolGuard: Audit Active Anchor File** to refresh diagnostics and Quick Fixes.\n\n`);
        }
        for (const f of matching) {
            md.appendMarkdown(`### 🛡️ SolGuard \`${f.rule_id}\` (${f.severity}) — ${f.title}\n\n`);
            if (f.patch?.attack_path) {
                const ap = f.patch.attack_path;
                if (ap.target_label) {
                    md.appendMarkdown(`**Vulnerable Target:** \`${ap.target_label}\`\n\n`);
                }
                md.appendMarkdown(`**Missing Constraint:** \`${ap.missing_constraint}\`\n\n`);
                md.appendMarkdown(`**Attack Path:**\n`);
                ap.exploit_steps.forEach((step, idx) => {
                    md.appendMarkdown(`${idx + 1}. ${step}\n`);
                });
                md.appendMarkdown(`\n**Impact:** ${ap.state_impact}\n\n`);
            }
            else {
                md.appendMarkdown(`**Root Cause:** ${f.root_cause}\n\n`);
            }
            md.appendMarkdown(`**Recommended Fix:** ${f.patch?.summary || f.fix}\n\n`);
            if (f.patch?.unified_diff) {
                md.appendCodeblock(f.patch.unified_diff, "diff");
            }
        }
        return new vscode.Hover(md, document.lineAt(position.line).range);
    }
}
exports.SolGuardHoverProvider = SolGuardHoverProvider;
//# sourceMappingURL=hover.js.map