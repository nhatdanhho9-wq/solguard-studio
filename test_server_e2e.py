#!/usr/bin/env python3
"""Live HTTP E2E tests for SolGuard Studio Web Server (port=0 ephemeral localhost)."""
from __future__ import annotations

import json
import socket
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from auditor import SAMPLE_SECURE_VAULT, SAMPLE_VULNERABLE_VAULT
from server import (
    SAMPLE_TOKEN2022_MULTIFILE,
    SAMPLE_TOKEN2022_VULNERABLE,
    SolGuardHandler,
    _md_code_fence,
    _md_escape_cell,
    format_markdown_report,
)


class TestSolGuardServerE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), SolGuardHandler)
        cls.port = cls.httpd.server_address[1]
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=3)

    def _request(self, method: str, path: str, payload=None, raw_bytes: bytes | None = None):
        url = f"{self.base_url}{path}"
        headers = {}
        data = None
        if raw_bytes is not None:
            data = raw_bytes
            headers["Content-Type"] = "application/json"
        elif payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, dict(resp.headers), resp.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            with e:
                return e.code, dict(e.headers), e.read().decode("utf-8")

    def test_root_html_exposes_rules_badge_and_presets(self):
        status, headers, body = self._request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", headers.get("Content-Type", ""))
        self.assertIn("SolGuard Studio", body)
        self.assertIn("rulesCatalogBadge", body)
        self.assertIn("btnLoadToken2022", body)
        self.assertIn("btnLoadMultiFile", body)
        self.assertIn("panel-rpc", body)
        self.assertIn("/api/audit-project", body)
        self.assertIn("/api/rules", body)

    def test_pitch_serves_only_the_demo_day_deck(self):
        deck = Path(__file__).resolve().parent / "demo_submission" / "DEMO_DAY_DECK.html"
        expected = deck.read_text(encoding="utf-8")
        self.assertIn("SolGuard", expected)
        for method, path in (("GET", "/pitch"), ("GET", "/pitch?ref=demo"), ("HEAD", "/pitch")):
            with self.subTest(method=method, path=path):
                status, headers, body = self._request(method, path)
                self.assertEqual(status, 200)
                self.assertEqual(headers["Content-Type"], "text/html; charset=utf-8")
                self.assertEqual(body, expected if method == "GET" else "")
                if method == "GET":
                    self.assertEqual(int(headers["Content-Length"]), len(body.encode("utf-8")))
                    self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(self._request("GET", "/pitch/DEMO_DAY_PITCH_SCRIPT.md")[0], 404)

    def test_navigation_away_during_response_is_a_clean_disconnect(self):
        # Deliver the complete request, then close before the first response byte.
        # A socket pair avoids timing a browser cancellation against the server.
        request, browser = socket.socketpair()
        with request, browser:
            browser.sendall(b"GET /pitch HTTP/1.0\r\n\r\n")
            browser.close()
            handler = SolGuardHandler(request, ("127.0.0.1", 0), self.httpd)
            self.assertTrue(handler.close_connection)

    def test_health_endpoint(self):
        status, headers, body = self._request("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertIn("application/json", headers.get("Content-Type", ""))
        data = json.loads(body)
        self.assertTrue(data["ok"])
        self.assertEqual(data["service"], "solguard-stvn")
        self.assertEqual(data["rules_count"], 13)

    def test_rules_catalog_returns_all_13_rules(self):
        status, _, body = self._request("GET", "/api/rules")
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertTrue(data["ok"])
        self.assertEqual(data["count"], 13)
        self.assertEqual(len(data["rules"]), 13)
        ids = [r["id"] for r in data["rules"]]
        self.assertEqual(ids, [f"SOL-{i:03d}" for i in range(1, 14)])
        for rule in data["rules"]:
            self.assertIn("name", rule)
            self.assertIn("severity", rule)
            self.assertIn("short_description", rule)
            self.assertIn("help", rule)

    def test_samples_endpoint_includes_token2022_and_multifile(self):
        status, _, body = self._request("GET", "/api/samples")
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertIn("vulnerable", data)
        self.assertIn("secure", data)
        self.assertIn("token2022", data)
        self.assertIn("multifile", data)
        self.assertIn("presets", data)
        self.assertIn("TransferHook", data["token2022"])
        self.assertGreaterEqual(len(data["multifile"]), 2)
        for entry in data["multifile"]:
            self.assertTrue(entry["filename"].endswith(".rs"))
            self.assertTrue(len(entry["source"]) > 20)

    def test_single_file_audit_vulnerable_token2022_and_secure(self):
        status, _, body = self._request(
            "POST",
            "/api/audit",
            {"filename": "vulnerable_vault.rs", "source": SAMPLE_VULNERABLE_VAULT},
        )
        self.assertEqual(status, 200)
        vuln = json.loads(body)
        vuln_ids = {f["rule_id"] for f in vuln["findings"]}
        self.assertLess(vuln["security_score"], 50)
        self.assertTrue({"SOL-001", "SOL-002", "SOL-003", "SOL-004", "SOL-006"}.issubset(vuln_ids))

        status_t, _, body_t = self._request(
            "POST",
            "/api/audit",
            {"filename": "token2022_hook_vault.rs", "source": SAMPLE_TOKEN2022_VULNERABLE},
        )
        self.assertEqual(status_t, 200)
        t22 = json.loads(body_t)
        t22_ids = {f["rule_id"] for f in t22["findings"]}
        self.assertTrue({"SOL-008", "SOL-009", "SOL-010"}.issubset(t22_ids))

        status_s, _, body_s = self._request(
            "POST",
            "/api/audit",
            {"filename": "secure_vault.rs", "source": SAMPLE_SECURE_VAULT},
        )
        self.assertEqual(status_s, 200)
        sec = json.loads(body_s)
        self.assertEqual(sec["security_score"], 100)
        self.assertEqual(sec["grade"], "A+")
        self.assertEqual(sec["total_findings"], 0)

    def test_audit_project_multifile_vulnerable(self):
        status, _, body = self._request(
            "POST",
            "/api/audit-project",
            {"files": SAMPLE_TOKEN2022_MULTIFILE},
        )
        self.assertEqual(status, 200)
        res = json.loads(body)
        self.assertTrue(res["ok"])
        self.assertEqual(res["files_count"], 2)
        self.assertEqual(
            res["files_scanned"],
            [
                "programs/t2022_vault/src/accounts.rs",
                "programs/t2022_vault/src/instructions.rs",
            ],
        )
        rule_ids = {f["rule_id"] for f in res["findings"]}
        finding_files = {f["file"] for f in res["findings"]}
        self.assertTrue({"SOL-001", "SOL-003", "SOL-004", "SOL-008", "SOL-009", "SOL-010"}.issubset(rule_ids))
        self.assertEqual(len(finding_files), 2)
        self.assertLess(res["security_score"], 50)

    def test_audit_project_multifile_secure(self):
        secure_files = [
            {
                "filename": "programs/vault/src/state.rs",
                "source": r"""use anchor_lang::prelude::*;
use anchor_spl::token::{Token, TokenAccount};

#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(
        mut,
        seeds = [b"vault", authority.key().as_ref()],
        bump = vault.bump,
        has_one = authority,
    )]
    pub vault: Account<'info, VaultState>,
    #[account(mut)]
    pub vault_ata: Account<'info, TokenAccount>,
    #[account(mut)]
    pub recipient_ata: Account<'info, TokenAccount>,
    pub authority: Signer<'info>,
    pub token_program: Program<'info, Token>,
}

#[account]
pub struct VaultState {
    pub authority: Pubkey,
    pub balance: u64,
    pub bump: u8,
}
""",
            },
            {
                "filename": "programs/vault/src/lib.rs",
                "source": r"""use anchor_lang::prelude::*;
use anchor_spl::token::{self, Transfer};
use crate::state::*;

#[program]
pub mod hardened_vault {
    use super::*;

    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        let vault = &mut ctx.accounts.vault;
        vault.balance = vault.balance.checked_sub(amount).ok_or(ErrorCode::Underflow)?;
        let seeds = &[b"vault", ctx.accounts.authority.key.as_ref(), &[vault.bump]];
        let signer_seeds = &[&seeds[..]];
        let cpi_ctx = CpiContext::new_with_signer(
            ctx.accounts.token_program.to_account_info(),
            Transfer {
                from: ctx.accounts.vault_ata.to_account_info(),
                to: ctx.accounts.recipient_ata.to_account_info(),
                authority: ctx.accounts.vault.to_account_info(),
            },
            signer_seeds,
        );
        token::transfer(cpi_ctx, amount)?;
        Ok(())
    }
}
""",
            },
        ]
        status, _, body = self._request("POST", "/api/audit-project", {"files": secure_files})
        self.assertEqual(status, 200)
        res = json.loads(body)
        self.assertTrue(res["ok"])
        self.assertEqual(res["files_count"], 2)
        self.assertEqual(res["security_score"], 100)
        self.assertEqual(res["grade"], "A+")
        self.assertEqual(res["total_findings"], 0)
        self.assertEqual(res["findings"], [])

    def test_invalid_payloads_and_404(self):
        status_empty, _, body_empty = self._request("POST", "/api/audit-project", {"files": []})
        self.assertEqual(status_empty, 400)
        self.assertFalse(json.loads(body_empty)["ok"])

        status_bad_entry, _, _ = self._request(
            "POST", "/api/audit-project", {"files": [{"filename": "", "source": "fn x(){}"}]}
        )
        self.assertEqual(status_bad_entry, 400)

        status_bad_json, _, _ = self._request("POST", "/api/audit-project", raw_bytes=b"{not-json")
        self.assertEqual(status_bad_json, 400)

        status_404, _, _ = self._request("GET", "/api/does-not-exist")
        self.assertEqual(status_404, 404)

    def test_export_markdown_escapes_table_pipes_and_fences_triple_backticks(self):
        # Unit-level check for Markdown table cell escaping (pipes, backslashes, newlines)
        self.assertEqual(_md_escape_cell("A | B \\| C\nD"), "A \\| B \\\\\\| C D")

        # Unit-level check for CommonMark dynamic backtick fencing (preserves triple backticks verbatim)
        fenced = _md_code_fence('let note = "```malicious```";', "rust")
        self.assertEqual(fenced[0], "````rust")
        self.assertEqual(fenced[1], 'let note = "```malicious```";')
        self.assertEqual(fenced[2], "````")

        # Live HTTP POST /api/export-markdown with triple backticks on a flagged line
        tricky_src = (
            "#[derive(Accounts)]\n"
            "pub struct PipeBacktick<'info> {\n"
            "    pub authority: AccountInfo<'info>, // ```break-fence``` | pipe\n"
            "}\n"
        )
        status, headers, md = self._request(
            "POST",
            "/api/export-markdown",
            {"filename": "tricky_fence.rs", "source": tricky_src},
        )
        self.assertEqual(status, 200)
        self.assertIn("text/markdown", headers.get("Content-Type", ""))
        self.assertIn("````rust\n", md)
        self.assertIn("// ```break-fence``` | pipe", md)
        self.assertIn("\n````\n", md)

        # Verify table rows never contain unescaped extra pipe columns even with pipes in rule metadata
        report = {
            "filename": "pipe|file.rs",
            "files_scanned": ["pipe|file.rs"],
            "lines_scanned": 1,
            "security_score": 100,
            "grade": "A+",
            "counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
            "total_findings": 0,
            "findings": [],
        }
        md_clean = format_markdown_report(report)
        table_lines = [ln for ln in md_clean.splitlines() if ln.startswith("| `SOL-")]
        self.assertEqual(len(table_lines), 13)
        for row in table_lines:
            # Strip escaped pipes before counting column delimiters (5 cols => 6 unescaped pipes)
            unescaped = row.replace("\\|", "")
            self.assertEqual(unescaped.count("|"), 6, f"Broken Markdown table row: {row}")

    def test_v2_studio_endpoints_benchmark_realworld_rust_engine_and_vsix(self):
        # /inspector route served alongside Studio
        st_insp, hdr_insp, body_insp = self._request("GET", "/inspector")
        self.assertEqual(st_insp, 200)
        self.assertIn("text/html", hdr_insp.get("Content-Type", ""))
        self.assertIn("SolGuard", body_insp)

        # /api/benchmark returns real measured 92-case multi-tool data
        st_b, _, body_b = self._request("GET", "/api/benchmark")
        self.assertEqual(st_b, 200)
        bench = json.loads(body_b)
        self.assertTrue(bench["ok"])
        self.assertIsNotNone(bench["external"])
        self.assertGreaterEqual(bench["external"]["total_cases"], 92)
        tool_ids = {t["id"] for t in bench["external"]["tools"]}
        self.assertTrue({"solguard-rust-ast", "solguard", "sec3-xray", "auditware-radar", "solana-fender"}.issubset(tool_ids))

        # /api/real-world-audits returns measured 8-protocol summary including Rust syn full audit metrics
        st_rw, _, body_rw = self._request("GET", "/api/real-world-audits")
        self.assertEqual(st_rw, 200)
        rw = json.loads(body_rw)
        self.assertTrue(rw["ok"])
        self.assertGreaterEqual(rw["repos_audited"], 8)
        self.assertGreater(rw.get("total_rust_audit_ms") or 0, 0)
        self.assertIsNotNone(rw["repos"][0].get("rust_ast_audit"))

        # POST /api/audit with python exposes consistent engine + engine_used + pinpoint attack_path targets
        st_py, _, body_py = self._request(
            "POST",
            "/api/audit",
            {"filename": "vulnerable_vault.rs", "source": SAMPLE_VULNERABLE_VAULT, "engine": "python"},
        )
        self.assertEqual(st_py, 200)
        py_data = json.loads(body_py)
        self.assertEqual(py_data.get("engine"), "python-stdlib")
        self.assertEqual(py_data.get("engine_used"), "python-stdlib")
        py_ap = py_data["findings"][0]["attack_path"]
        self.assertEqual(py_ap.get("instruction"), "withdraw")
        self.assertEqual(py_ap.get("accounts_struct"), "Withdraw")
        self.assertEqual(py_ap.get("vulnerable_field"), "vault")
        self.assertTrue(py_ap.get("mitigation"))
        self.assertTrue(py_ap.get("state_impact"))

        # POST /api/audit with rust-syn returns 13-rule engine + unified patch + account_graph + full attack_path
        st_rs, _, body_rs = self._request(
            "POST",
            "/api/audit",
            {"filename": "vulnerable_vault.rs", "source": SAMPLE_VULNERABLE_VAULT, "engine": "rust-syn"},
        )
        self.assertEqual(st_rs, 200)
        rs_data = json.loads(body_rs)
        self.assertIn("rust", rs_data.get("engine", ""))
        self.assertIn("rust", rs_data.get("engine_used", ""))
        self.assertIn("account_graph", rs_data)
        self.assertTrue(rs_data["findings"][0]["patch"]["unified_diff"])
        rs_ap = rs_data["findings"][0]["attack_path"]
        self.assertTrue(rs_ap["exploit_steps"])
        self.assertEqual(rs_ap.get("instruction"), "withdraw")
        self.assertEqual(rs_ap.get("accounts_struct"), "Withdraw")
        self.assertEqual(rs_ap.get("vulnerable_field"), "vault")
        self.assertTrue(rs_ap.get("mitigation"))
        self.assertTrue(rs_ap.get("state_impact"))

        # POST /api/audit accepts rust & auto engine aliases identically to rust-syn
        for eng_alias in ("rust", "auto"):
            st_al, _, body_al = self._request(
                "POST",
                "/api/audit",
                {"filename": "vulnerable_vault.rs", "source": SAMPLE_VULNERABLE_VAULT, "engine": eng_alias},
            )
            self.assertEqual(st_al, 200)
            al_data = json.loads(body_al)
            self.assertIn("rust", al_data.get("engine_used", ""), f"Expected rust engine for alias={eng_alias}: {al_data}")

        # POST /api/export-markdown honors engine=rust-syn (13 rules) and GitHub repo metadata
        st_md_rs, _, md_rs = self._request(
            "POST",
            "/api/export-markdown",
            {"filename": "vulnerable_vault.rs", "source": SAMPLE_VULNERABLE_VAULT, "engine": "rust-syn"},
        )
        self.assertEqual(st_md_rs, 200)
        self.assertIn("Rust `syn 2.0` AST", md_rs)
        self.assertIn("| `SOL-013` |", md_rs)

        gh_rep = {
            "repo": {
                "slug": "paxosglobal/solana-programs",
                "name": "solana-programs",
                "url": "https://github.com/paxosglobal/solana-programs",
                "commit_short": "90325c53ddb2",
                "subdir": "programs",
            },
            "files_scanned": ["programs/a.rs"],
            "lines_scanned": 42,
            "security_score": 100,
            "grade": "A+",
            "total_findings": 0,
            "counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
            "engine_used": "solguard-ast-rust-syn-2.0",
            "findings": [],
        }
        st_md_gh, hdr_md_gh, md_gh = self._request("POST", "/api/export-markdown", {"report": gh_rep})
        self.assertEqual(st_md_gh, 200)
        self.assertIn("solana-programs-audit-report.md", hdr_md_gh.get("Content-Disposition", ""))
        self.assertIn("paxosglobal/solana-programs", md_gh)
        self.assertIn("`90325c53ddb2`", md_gh)

        # Packaged .vsix download returns binary OPC archive
        req = urllib.request.Request(f"{self.base_url}/downloads/solguard-vscode-2.0.0.vsix", method="GET")
        with urllib.request.urlopen(req, timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            raw = resp.read()
            self.assertGreater(len(raw), 5000)
            self.assertEqual(raw[:2], b"PK")

    def test_github_auditor_python_mode_enriches_pinpoint_attack_path_targets(self):
        from auditor import audit_anchor_project
        from github_auditor import _enrich_report

        files = [{"filename": "programs/vault/src/lib.rs", "source": SAMPLE_VULNERABLE_VAULT}]
        report = audit_anchor_project(files)
        _enrich_report(report, files)
        self.assertGreater(len(report["findings"]), 0)
        sol002_targets = {
            (f["attack_path"].get("instruction"), f["attack_path"].get("accounts_struct"), f["attack_path"].get("vulnerable_field"))
            for f in report["findings"]
            if f["rule_id"] == "SOL-002"
        }
        self.assertIn(("withdraw", "Withdraw", "vault"), sol002_targets)
        self.assertIn(("close_vault", "CloseVault", "vault"), sol002_targets)
        sol003_first = next(f for f in report["findings"] if f["rule_id"] == "SOL-003")
        self.assertEqual(sol003_first["attack_path"].get("instruction"), "withdraw")
        self.assertEqual(sol003_first["attack_path"].get("accounts_struct"), "Withdraw")


if __name__ == "__main__":
    unittest.main()
