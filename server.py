#!/usr/bin/env python3
"""SolGuard Studio Web Server (100% pure stdlib, zero external deps, port 9188)."""
from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

ROOT = pathlib.Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from auditor import (
    SAMPLE_SECURE_VAULT,
    SAMPLE_VULNERABLE_VAULT,
    audit_anchor_project,
    audit_anchor_source,
)
from rpc_inspector import PRESETS, inspect_solana_address
from solguard_cli import RULES_CATALOG, TOOL_VERSION

MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB guard


def _safe_md_filename(target_name: str) -> str:
    stem = pathlib.Path(target_name or "solguard").stem
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", stem).strip("-._") or "solguard"
    return f"{cleaned}-audit-report.md"


def _md_escape_cell(text: str) -> str:
    s = str(text).replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    s = s.replace("\\", "\\\\").replace("|", "\\|")
    return s.strip()


def _md_code_fence(snippet: str, lang: str = "rust") -> list[str]:
    runs = [len(m.group(0)) for m in re.finditer(r"`+", snippet)]
    fence = "`" * max(3, (max(runs) + 1) if runs else 3)
    return [f"{fence}{lang}", snippet, fence]


def format_markdown_report(report: dict) -> str:
    """Render a deterministic SolGuard audit dict into a structured Markdown report."""
    files_scanned = report.get("files_scanned") or [report.get("filename") or "lib.rs"]
    primary = report.get("filename") or files_scanned[0]
    score = report.get("security_score", 0)
    grade = report.get("grade", "F")
    lines_scanned = report.get("lines_scanned", 0)
    total_findings = report.get("total_findings", 0)
    counts = report.get("counts") or {}
    findings = report.get("findings") or []

    rule_counts: dict[str, int] = {}
    for f in findings:
        rid = str(f.get("rule_id") or "")
        rule_counts[rid] = rule_counts.get(rid, 0) + 1

    target_label = (
        f"`{primary}`" if len(files_scanned) == 1 else f"{len(files_scanned)} files (`{primary}` + {len(files_scanned) - 1} more)"
    )
    files_inline = ", ".join(f"`{fn}`" for fn in files_scanned)

    out = [
        "# SolGuard Security Audit Report",
        "",
        "## Executive Summary",
        "",
        f"- **Target**: {target_label}",
        f"- **Files Scanned**: {files_inline}",
        f"- **Lines Scanned**: {lines_scanned}",
        f"- **Security Score**: **{score}/100**",
        f"- **Grade**: **{grade}**",
        f"- **Total Findings**: {total_findings} "
        f"(CRITICAL: {counts.get('CRITICAL', 0)}, HIGH: {counts.get('HIGH', 0)}, "
        f"MEDIUM: {counts.get('MEDIUM', 0)}, LOW: {counts.get('LOW', 0)})",
        f"- **Engine**: SolGuard v{TOOL_VERSION} ({len(RULES_CATALOG)} deterministic Anchor rules)",
        "",
        "## Rule Summary Table",
        "",
        "| Rule ID | Rule Name | Severity | Status | Findings |",
        "| :--- | :--- | :--- | :--- | ---: |",
    ]

    for rule in RULES_CATALOG:
        rid = rule["id"]
        hit_count = rule_counts.get(rid, 0)
        status = "FAIL" if hit_count > 0 else "PASS"
        out.append(
            f"| `{_md_escape_cell(rid)}` | {_md_escape_cell(rule['name'])} | {_md_escape_cell(rule['severity'])} | {_md_escape_cell(status)} | {hit_count} |"
        )

    out.extend(["", "## Line-by-Line Remediation", ""])
    if not findings:
        out.append(
            f"All {len(RULES_CATALOG)} deterministic Anchor security rules (`SOL-001`..`SOL-{len(RULES_CATALOG):03d}`) "
            "passed with **0 findings** detected."
        )
        out.append("")
        return "\n".join(out)

    for idx, f in enumerate(findings, start=1):
        rid = f.get("rule_id", "SOL-000")
        title = f.get("title", "Security Finding")
        sev = f.get("severity", "MEDIUM")
        file_ref = f.get("file") or primary
        line_no = f.get("line", 1)
        root_cause = f.get("root_cause", "")
        fix = f.get("fix", "")
        snippet = (f.get("snippet") or "").strip()

        out.append(f"### {idx}. [{rid}] {title}")
        out.append("")
        out.append(f"- **Severity**: `{sev}`")
        out.append(f"- **Location**: `{file_ref}:{line_no}`")
        out.append(f"- **Root Cause**: {root_cause}")
        out.append(f"- **Remediation**: {fix}")
        if snippet:
            out.append("")
            out.extend(_md_code_fence(snippet, "rust"))
        out.append("")

    return "\n".join(out)

SAMPLE_TOKEN2022_VULNERABLE = r"""use anchor_lang::prelude::*;
use anchor_spl::token_2022;

declare_id!("SoLGuardT2022Vu1n1111111111111111111111111");

#[program]
pub mod token2022_hook_vault {
    use super::*;

    pub fn mint_with_hook(ctx: Context<MintWithHook>, amount: u64, user_bump: u8) -> Result<()> {
        // Bug SOL-008: Unvalidated Token-2022 TransferHook & PermanentDelegate extension authority
        let _ext = "TransferHook";
        let _delegate = PermanentDelegate::default();
        let _hook = TransferHook::default();

        // Bug SOL-009: CPI signer propagation with caller-supplied bump and unchecked token_program
        let seeds = &[b"treasury".as_ref(), &[user_bump]];
        let signer_seeds = &[&seeds[..]];
        let cpi_ctx = CpiContext::new_with_signer(
            ctx.accounts.token_program.to_account_info(),
            token_2022::MintTo {
                mint: ctx.accounts.mint.to_account_info(),
                to: ctx.accounts.recipient.to_account_info(),
                authority: ctx.accounts.treasury.to_account_info(),
            },
            signer_seeds,
        );
        // Bug SOL-008: Token-2022 mint_to CPI with untyped token_program
        token_2022::mint_to(cpi_ctx, amount)?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct MintWithHook<'info> {
    // Bug SOL-010: PDA seeds missing canonical bump constraint
    #[account(mut, seeds = [b"treasury"])]
    pub treasury: Account<'info, TreasuryState>,
    #[account(mut)]
    pub mint: Account<'info, Mint>,
    #[account(mut)]
    pub recipient: Account<'info, TokenAccount>,
    // Bug SOL-001 & SOL-007: Unchecked authority without Signer<'info>
    pub hook_authority: AccountInfo<'info>,
    // Bug SOL-004 & SOL-007: Untyped token_program instead of Program<'info, Token2022>
    pub token_program: UncheckedAccount<'info>,
}

#[account]
pub struct TreasuryState {
    pub authority: Pubkey,
    pub total_minted: u64,
    pub bump: u8,
}
"""

SAMPLE_TOKEN2022_MULTIFILE = [
    {
        "filename": "programs/t2022_vault/src/accounts.rs",
        "source": r"""use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct MintWithHook<'info> {
    #[account(mut, seeds = [b"treasury"])]
    pub treasury: Account<'info, TreasuryState>,
    #[account(mut)]
    pub mint: Account<'info, Mint>,
    #[account(mut)]
    pub recipient: Account<'info, TokenAccount>,
    pub hook_authority: AccountInfo<'info>,
    pub token_program: UncheckedAccount<'info>,
}

#[derive(Accounts)]
pub struct BackupPool<'info> {
    #[account(mut, seeds = [b"treasury"], bump)]
    pub backup_treasury: Account<'info, TreasuryState>,
    pub payer: Signer<'info>,
}

#[account]
pub struct TreasuryState {
    pub authority: Pubkey,
    pub total_minted: u64,
    pub bump: u8,
}
""",
    },
    {
        "filename": "programs/t2022_vault/src/instructions.rs",
        "source": r"""use anchor_lang::prelude::*;
use anchor_spl::token_2022;
use crate::accounts::*;

#[program]
pub mod t2022_vault {
    use super::*;

    pub fn mint_with_hook(ctx: Context<MintWithHook>, amount: u64, user_bump: u8) -> Result<()> {
        let _hook = TransferHook::default();
        let _delegate = PermanentDelegate::default();

        let treasury = &mut ctx.accounts.treasury;
        treasury.total_minted = treasury.total_minted + amount;

        let seeds = &[b"treasury".as_ref(), &[user_bump]];
        let signer_seeds = &[&seeds[..]];
        let cpi_ctx = CpiContext::new_with_signer(
            ctx.accounts.token_program.to_account_info(),
            token_2022::MintTo {
                mint: ctx.accounts.mint.to_account_info(),
                to: ctx.accounts.recipient.to_account_info(),
                authority: ctx.accounts.treasury.to_account_info(),
            },
            signer_seeds,
        );
        token_2022::mint_to(cpi_ctx, amount)?;
        Ok(())
    }
}
""",
    },
]


class SolGuardHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send_json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, html: str, code=200):
        body = html.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_markdown(self, md: str, download_filename: str, code=200):
        body = md.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/markdown; charset=utf-8")
        self.send_header("Content-Disposition", f'attachment; filename="{download_filename}"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _validate_project_files(self, files):
        if not isinstance(files, list) or len(files) == 0:
            return None, (
                400,
                {
                    "ok": False,
                    "error": "files_required",
                    "detail": 'Expected non-empty "files" array of {"filename": str, "source": str}.',
                },
            )
        normalized = []
        for idx, item in enumerate(files):
            if not isinstance(item, dict):
                return None, (400, {"ok": False, "error": "invalid_file_entry", "index": idx})
            fn = item.get("filename")
            src = item.get("source")
            if not isinstance(fn, str) or not fn.strip() or not isinstance(src, str):
                return None, (
                    400,
                    {
                        "ok": False,
                        "error": "invalid_file_entry",
                        "index": idx,
                        "detail": "Each file must include non-empty string 'filename' and string 'source'.",
                    },
                )
            normalized.append({"filename": fn.strip(), "source": src})
        return normalized, None

    def _read_json_body(self):
        raw_len = self.headers.get("Content-Length")
        if not raw_len:
            return {}, None
        try:
            ln = int(raw_len)
        except ValueError:
            return None, (400, {"ok": False, "error": "invalid_content_length"})
        if ln < 0:
            return None, (400, {"ok": False, "error": "invalid_content_length"})
        if ln > MAX_BODY_BYTES:
            return None, (413, {"ok": False, "error": "payload_too_large"})
        if ln == 0:
            return {}, None
        raw = self.rfile.read(ln)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None, (400, {"ok": False, "error": "invalid_json"})
        if not isinstance(parsed, dict):
            return None, (400, {"ok": False, "error": "expected_json_object"})
        return parsed, None

    def do_GET(self):
        p = urlparse(self.path).path
        if p in ("/", "/index.html"):
            self._send_html((ROOT / "index.html").read_text(encoding="utf-8"))
        elif p == "/favicon.ico":
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif p == "/api/health":
            self._send_json({
                "ok": True,
                "service": "solguard-stvn",
                "version": TOOL_VERSION,
                "rules_count": len(RULES_CATALOG),
            })
        elif p == "/api/rules":
            self._send_json({
                "ok": True,
                "count": len(RULES_CATALOG),
                "rules": RULES_CATALOG,
            })
        elif p == "/api/samples":
            self._send_json({
                "vulnerable": SAMPLE_VULNERABLE_VAULT,
                "secure": SAMPLE_SECURE_VAULT,
                "token2022": SAMPLE_TOKEN2022_VULNERABLE,
                "multifile": SAMPLE_TOKEN2022_MULTIFILE,
                "presets": PRESETS,
            })
        elif p == "/api/tests":
            r = subprocess.run(
                [sys.executable, "-m", "unittest", "-v", "test_solguard.py"],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                timeout=15,
            )
            self._send_json({"ok": r.returncode == 0, "output": (r.stderr or r.stdout or "").strip()})
        else:
            self._send_json({"error": "not_found"}, 404)

    def do_POST(self):
        p = urlparse(self.path).path
        if p not in ("/api/audit", "/api/audit-project", "/api/export-markdown", "/api/inspect-rpc"):
            self._send_json({"error": "not_found"}, 404)
            return

        body, err = self._read_json_body()
        if err is not None:
            code, payload = err
            self._send_json(payload, code)
            return

        if p == "/api/audit":
            src = str(body.get("source") or "")
            fn = str(body.get("filename") or "lib.rs")
            self._send_json(audit_anchor_source(src, fn))
        elif p == "/api/audit-project":
            normalized, ferr = self._validate_project_files(body.get("files"))
            if ferr is not None:
                code, payload = ferr
                self._send_json(payload, code)
                return
            report = audit_anchor_project(normalized)
            report["ok"] = True
            report["files_count"] = len(report.get("files_scanned", []))
            self._send_json(report)
        elif p == "/api/export-markdown":
            if "files" in body:
                normalized, ferr = self._validate_project_files(body.get("files"))
                if ferr is not None:
                    code, payload = ferr
                    self._send_json(payload, code)
                    return
                report = audit_anchor_project(normalized)
                dl_name = _safe_md_filename("solguard-project" if len(normalized) > 1 else normalized[0]["filename"])
            elif isinstance(body.get("source"), str):
                src = body["source"]
                fn = str(body.get("filename") or "lib.rs").strip() or "lib.rs"
                report = audit_anchor_source(src, fn)
                dl_name = _safe_md_filename(fn)
            else:
                self._send_json(
                    {
                        "ok": False,
                        "error": "source_or_files_required",
                        "detail": 'Provide either {"source": str, "filename": str} or {"files": [{"filename": str, "source": str}]}.',
                    },
                    400,
                )
                return
            self._send_markdown(format_markdown_report(report), dl_name)
        elif p == "/api/inspect-rpc":
            addr = str(body.get("address") or "").strip()
            net = str(body.get("network") or "mainnet").strip()
            try:
                result = inspect_solana_address(addr, net)
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, 500)
                return
            self._send_json(result)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 9188
    srv = ThreadingHTTPServer(("127.0.0.1", port), SolGuardHandler)
    print(f"SolGuard Studio live at http://127.0.0.1:{port}", flush=True)
    srv.serve_forever()
