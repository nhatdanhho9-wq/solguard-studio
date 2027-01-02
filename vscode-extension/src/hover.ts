import * as path from "path";
import * as vscode from "vscode";
import {
  AuditStateStore,
  evaluatePatchFreshness,
  FindingsStore,
  isSnapshotStale,
} from "./codeActions";

export class SolGuardHoverProvider implements vscode.HoverProvider {
  constructor(
    private readonly store: FindingsStore,
    private readonly stateStore?: AuditStateStore
  ) {}

  provideHover(document: vscode.TextDocument, position: vscode.Position): vscode.Hover | undefined {
    const rawPath = document.uri.fsPath;
    const normPath = path.normalize(path.resolve(rawPath));
    const findings = this.store.get(normPath) || this.store.get(rawPath) || [];
    const matching = findings.filter((f) => Math.max(0, f.line - 1) === position.line);
    if (!matching.length) {
      return undefined;
    }

    const snapshot = this.stateStore?.get(normPath) || this.stateStore?.get(rawPath);
    const docStale = isSnapshotStale(document, snapshot, matching[0]?.scan_seq);
    const patchStale = matching.some(
      (f) => f.patch && !evaluatePatchFreshness(document, f.patch, snapshot, f.scan_seq).fresh
    );

    const md = new vscode.MarkdownString();
    md.isTrusted = true;

    if (docStale.stale || patchStale) {
      md.appendMarkdown(
        `> ⚠️ **Stale audit (document edited since last scan):** Save or run **SolGuard: Audit Active Anchor File** to refresh diagnostics and Quick Fixes.\n\n`
      );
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
      } else {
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
