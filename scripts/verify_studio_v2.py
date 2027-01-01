#!/usr/bin/env python3
"""Live Playwright E2E verification & screenshot capture for SolGuard Studio v2.0.

Exercises real DOM clicks, real keyboard input, Rust syn 2.0 AST engine toggle,
Account-Constraint Graph, Attack-Path + Unified Rust Diff, live opt-in RTX 3060
GPU AI Triage, live GitHub repo clone+audit, 8-tool Head-to-Head Benchmark Explorer,
DX/.vsix download verification, and Desktop (1440x900) + Mobile (390x844) layout
with strict 0 console/page errors and 0px horizontal overflow.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import io
import json
import pathlib
import sys
import urllib.request
import zipfile

from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_OUT = ROOT.parent / "screenshots"
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))

from test_ui_playwright import _launch_chromium


def _assert_zero_overflow(page, label: str) -> int:
    m = page.evaluate(
        "() => ({ sw: document.documentElement.scrollWidth, iw: window.innerWidth })"
    )
    overflow = int(m["sw"]) - int(m["iw"])
    assert overflow <= 0, f"Horizontal overflow on {label}: {m}"
    return overflow


def verify_vsix_endpoint(base: str) -> int:
    url = base.rstrip("/") + "/downloads/solguard-vscode-2.0.0.vsix"
    with urllib.request.urlopen(url, timeout=10) as resp:
        assert resp.status == 200, f"Expected 200 on {url}, got {resp.status}"
        data = resp.read()
    with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
        names = zf.namelist()
        assert "[Content_Types].xml" in names, f"Invalid VSIX: {names[:5]}"
        assert "extension/package.json" in names, f"Missing extension/package.json in VSIX"
    return len(data)


def _check_gpu_verdict(page, gpu: dict) -> dict:
    """Check the actual response before accepting any rendered verdict."""
    button = page.locator("#gpubtn_aud_0")
    if gpu.get("ready") is not True:
        assert button.is_disabled() and "Offline" in page.inner_text("#gpuStatusPill")
        raise RuntimeError("GPU triage offline. No live verdict captured.")
    assert "RTX 3060" in (gpu.get("gpu_name") or "")
    assert button.is_enabled()
    with page.expect_response("**/api/gpu-triage", timeout=65000) as response:
        button.click()
    result = response.value
    assert result.ok and result.request.method == "POST"
    data = result.json()
    assert data.get("ok") is True and data.get("deterministic_engine_untouched") is True
    assert data["cost_usd"] == 0 and data["latency_ms"] > 0
    rule = result.request.post_data_json["finding"]["rule_id"]
    assert rule == page.locator("#findingsList .finding").first.get_attribute("data-rule")
    verdict = data["triage_verdict"]
    assert verdict in {"TRUE_POSITIVE", "LIKELY_FALSE_POSITIVE", "NEEDS_CONTEXT"}
    assert data["exploit_path_steps"] and data["recommended_rust_fix"]
    card = page.locator("#gpu_aud_0")
    card.locator(".gpu-box-head strong").wait_for()
    assert card.locator(".gpu-box-head strong").inner_text() == verdict
    assert "Fix Guidance:" in card.inner_text()
    assert card.evaluate("el => el.scrollWidth <= el.clientWidth")
    return {"rule": rule, "verdict": verdict, "latency_ms": data["latency_ms"], "device": gpu["gpu_name"],
            "model": data.get("model") or gpu.get("model"), "response_sha256": sha256(result.body()).hexdigest()}


def verify_gpu_proof(browser, base: str, out_dir: pathlib.Path) -> list:
    """Use only the bundled Vault sample. Never publish a partial two-screen run."""
    if not __debug__:
        raise RuntimeError("Run the proof without Python optimization so assertions are enabled.")
    captures = []
    for width, height in ((1440, 900), (390, 844)):
        page = browser.new_page(viewport={"width": width, "height": height})
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
        try:
            with page.expect_response("**/api/health") as health:
                response = page.goto(base.rstrip("/") + "/")
            assert response.status == 200 and health.value.ok
            page.wait_for_selector("#findingsList .finding")
            before = page.evaluate("JSON.stringify(LAST_AUDIT_REPORT)")
            row = _check_gpu_verdict(page, health.value.json()["gpu_triage"])
            assert page.evaluate("JSON.stringify(LAST_AUDIT_REPORT)") == before
            row["overflow_px"] = _assert_zero_overflow(page, "GPU verdict")
            # The desktop findings panel scrolls independently. Capture the whole response.
            page.locator("#findingsList").evaluate("el => el.classList.add('unbounded')")
            png = page.locator("#gpu_aud_0").screenshot(animations="disabled")
            assert not errors, errors
            row.update(file=f"gpu-verdict-{width}x{height}.png", sha256=sha256(png).hexdigest(), errors=errors)
            captures.append((row, png))
        finally:
            page.close()
    out_dir.mkdir(parents=True, exist_ok=True)
    for row, png in captures:
        (out_dir / row["file"]).write_bytes(png)
    return [row for row, _ in captures]


def run_verification(base: str, out_dir: pathlib.Path, live_gpu: bool = True) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    base = base.rstrip("/")

    # 1. Verify /api/health and VSIX download over HTTP
    with urllib.request.urlopen(f"{base}/api/health", timeout=10) as resp:
        assert resp.status == 200
        health = json.loads(resp.read().decode("utf-8"))
    assert health.get("ok") is True, health
    assert health.get("rust_engine_available") is True, health
    assert health.get("benchmark_ready") is True, health
    assert health.get("vsix_available") is True, health
    vsix_bytes = verify_vsix_endpoint(base)

    summary = {
        "base_url": base,
        "health": health,
        "vsix_bytes": vsix_bytes,
        "screenshots": [],
        "checks": {},
    }

    with sync_playwright() as pw:
        browser = _launch_chromium(pw)
        try:
            # ================= DESKTOP 1440x900 =================
            ctx = browser.new_context(viewport={"width": 1440, "height": 900}, accept_downloads=True)
            page = ctx.new_page()
            console_errors: list[str] = []
            page_errors: list[str] = []
            page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
            page.on("pageerror", lambda e: page_errors.append(str(e)))

            resp = page.goto(base + "/", wait_until="networkidle", timeout=20000)
            assert resp and resp.status == 200
            page.wait_for_selector("#findingsList .finding", timeout=15000)
            page.wait_for_selector("#accountGraphCards .graph-node", timeout=10000)
            _assert_zero_overflow(page, "desktop-initial")

            # Switch to Rust syn 2.0 AST (13 rules)
            page.click("#engBtnRust")
            page.wait_for_function(
                "() => document.getElementById('sevCounts').innerText.includes('RUST SYN 2.0 AST')",
                timeout=10000,
            )
            page.wait_for_selector("#findingsList .attack-panel:not(.hidden)", timeout=10000)
            page.wait_for_selector("#findingsList .diff-panel:not(.hidden)", timeout=10000)

            # Trigger live opt-in RTX 3060 GPU AI Triage on first finding if GPU is ready
            gpu_verified = False
            if live_gpu and (health.get("gpu_triage") or {}).get("ready"):
                _check_gpu_verdict(page, health["gpu_triage"])
                gpu_verified = True
            summary["checks"]["desktop_rust_ast_and_gpu_triage"] = {
                "overflow_px": _assert_zero_overflow(page, "desktop-auditor-rust-gpu"),
                "gpu_triage_verified": gpu_verified,
            }
            p_aud = out_dir / "studio-auditor-1440x900.png"
            page.evaluate("window.scrollTo(0, 0)")
            page.screenshot(path=str(p_aud))
            summary["screenshots"].append(str(p_aud))

            # Capture unclipped view of Attack-Path + Side-by-Side Rust Diff + live RTX 3060 Triage Verdict
            page.evaluate(
                "() => { const fl = document.getElementById('findingsList'); "
                "if (fl) { fl.dataset.prevMaxH = fl.style.maxHeight || ''; fl.dataset.prevOv = fl.style.overflow || ''; "
                "fl.style.maxHeight = 'none'; fl.style.overflow = 'visible'; } }"
            )
            first_card = page.locator("#findingsList .finding").first
            first_card.scroll_into_view_if_needed()
            p_ap = out_dir / "studio-attack-path-gpu-1440x900.png"
            first_card.screenshot(path=str(p_ap))
            page.evaluate(
                "() => { const fl = document.getElementById('findingsList'); "
                "if (fl) { fl.style.maxHeight = fl.dataset.prevMaxH || ''; fl.style.overflow = fl.dataset.prevOv || ''; } }"
            )
            summary["screenshots"].append(str(p_ap))

            # Verify Copy Unified Diff button gives tactile confirmation even on HTTP origins
            copy_btn = page.locator("#findingsList .finding").first.locator("button:has-text('Copy Unified Diff')")
            copy_btn.click()
            page.wait_for_function(
                "() => { const b = document.querySelector('#findingsList .finding .diff-head button'); "
                "return b && b.textContent.trim() === 'Copied!'; }",
                timeout=5000,
            )
            summary["checks"]["desktop_copy_diff_button"] = True

            # Tab 2: Live GitHub Repo URL Auditor (real git clone + Rust syn audit of Midas)
            page.click("#tabBtnGithub")
            page.wait_for_selector("#panel-github:not(.hidden)")
            page.fill("#ghUrl", "https://github.com/midas-apps/contracts-solana")
            page.fill("#ghSubdir", "programs")
            page.select_option("#ghEngine", "rust-syn")
            page.click("#btnAuditGithub")
            page.wait_for_selector("#ghSummaryGrid:not(.hidden)", timeout=45000)
            gh_summary_txt = page.locator("#ghSummaryGrid").inner_text()
            assert "midas-apps/contracts-solana" in gh_summary_txt, gh_summary_txt
            assert ".rs files" in gh_summary_txt, gh_summary_txt
            gh_findings_txt = page.locator("#ghFindingsList").inner_text()
            assert "-> ." not in gh_findings_txt, f"Stray leading dot in Attack-Path target: {gh_findings_txt[:220]}"
            with page.expect_download(timeout=15000) as gh_dl_info:
                page.click("#btnExportGhMd")
            gh_md_path = gh_dl_info.value.path()
            gh_md_text = pathlib.Path(gh_md_path).read_text(encoding="utf-8")
            assert "midas-apps/contracts-solana" in gh_md_text, "Missing repo slug in exported GitHub Markdown"
            assert "SOL-008" in gh_md_text, "Missing SOL-008 finding in exported GitHub Markdown"
            summary["checks"]["desktop_github_live_audit"] = {
                "overflow_px": _assert_zero_overflow(page, "desktop-github-audit"),
                "markdown_export_bytes": len(gh_md_text),
                "summary_preview": gh_summary_txt.replace("\n", " | ")[:220],
            }
            p_gh = out_dir / "studio-github-1440x900.png"
            page.evaluate("window.scrollTo(0, 0)")
            page.screenshot(path=str(p_gh))
            summary["screenshots"].append(str(p_gh))

            # Tab 3: Interactive Head-to-Head Benchmark Explorer (92 cases + 8 real-world repos)
            page.click("#tabBtnBenchmark")
            page.wait_for_selector("#panel-benchmark:not(.hidden)")
            page.wait_for_selector("#benchToolsTableWrap table tbody tr", timeout=15000)
            page.wait_for_selector("#caseMatrixWrap table tbody tr", timeout=15000)
            page.wait_for_selector("#realWorldTableWrap table tbody tr", timeout=15000)
            bench_txt = page.locator("#benchToolsTableWrap").inner_text()
            for tool_name in ("Sec3 X-Ray", "Auditware Radar", "Solana Fender", "Anchor Sentinel"):
                assert tool_name in bench_txt, f"Missing {tool_name} in benchmark table"

            # Exercise interactive slice switcher + case filter
            page.select_option("#benchSliceSel", "all_idiomatic")
            page.select_option("#caseOutcomeFilter", "disagree")
            disagree_rows = page.locator("#caseMatrixWrap table tbody tr").count()
            assert disagree_rows > 0, "Expected disagreement cases in case matrix"
            page.select_option("#benchSliceSel", "in_scope_idiomatic")
            page.select_option("#caseOutcomeFilter", "all")

            case_wrap_overflow = page.evaluate(
                "() => { const w = document.getElementById('caseMatrixWrap'); return w ? (w.scrollWidth - w.clientWidth) : 0; }"
            )
            assert case_wrap_overflow <= 0, f"Case matrix clipped on 1440px desktop: overflow={case_wrap_overflow}px"
            summary["checks"]["desktop_benchmark_explorer"] = {
                "overflow_px": _assert_zero_overflow(page, "desktop-benchmark"),
                "case_matrix_overflow_px": case_wrap_overflow,
                "disagreement_cases": disagree_rows,
                "real_world_rows": page.locator("#realWorldTableWrap table tbody tr").count(),
            }
            p_bench = out_dir / "studio-benchmark-1440x900.png"
            page.evaluate("window.scrollTo(0, 0)")
            page.screenshot(path=str(p_bench))
            summary["screenshots"].append(str(p_bench))

            # Capture live 8-protocol Real-World Audit Table (13-rule Python vs 13-rule Rust syn 2.0)
            rw_card = page.locator("#realWorldTableWrap").locator("xpath=ancestor::div[@class='card']").first
            rw_card.scroll_into_view_if_needed()
            p_rw = out_dir / "studio-realworld-1440x900.png"
            page.screenshot(path=str(p_rw))
            summary["screenshots"].append(str(p_rw))

            # Tab 5: DX, VS Code .vsix & Live Tests
            page.click("#tabBtnTests")
            page.wait_for_selector("#panel-tests:not(.hidden)")
            page.wait_for_function(
                "() => document.getElementById('testOutput').innerText.includes('OK')",
                timeout=25000,
            )
            page.wait_for_function(
                "() => !document.getElementById('gpuTelemetryBox').innerText.includes('Probing')",
                timeout=10000,
            )
            summary["checks"]["desktop_dx_and_tests"] = {
                "overflow_px": _assert_zero_overflow(page, "desktop-dx-tests"),
                "tests_ok": "OK" in page.locator("#testOutput").inner_text(),
            }
            p_dx = out_dir / "studio-dx-1440x900.png"
            page.evaluate("window.scrollTo(0, 0)")
            page.screenshot(path=str(p_dx))
            summary["screenshots"].append(str(p_dx))

            assert not console_errors, f"Desktop console errors: {console_errors}"
            assert not page_errors, f"Desktop page errors: {page_errors}"
            summary["checks"]["desktop_console_and_page_errors"] = 0
            ctx.close()

            # ================= MOBILE 390x844 =================
            mctx = browser.new_context(
                viewport={"width": 390, "height": 844},
                is_mobile=True,
                has_touch=True,
            )
            mpage = mctx.new_page()
            m_console: list[str] = []
            m_page_err: list[str] = []
            mpage.on("console", lambda m: m_console.append(m.text) if m.type == "error" else None)
            mpage.on("pageerror", lambda e: m_page_err.append(str(e)))

            mresp = mpage.goto(base + "/", wait_until="networkidle", timeout=20000)
            assert mresp and mresp.status == 200
            mpage.wait_for_selector("#findingsList .finding", timeout=15000)
            ov_aud = _assert_zero_overflow(mpage, "mobile-auditor")
            p_mob = out_dir / "studio-mobile-390x844.png"
            mpage.evaluate("window.scrollTo(0, 0)")
            mpage.screenshot(path=str(p_mob))
            summary["screenshots"].append(str(p_mob))

            # Also check Benchmark & GitHub tabs on mobile for 0px overflow
            mpage.click("#tabBtnBenchmark")
            mpage.wait_for_selector("#benchToolsTableWrap table tbody tr", timeout=15000)
            ov_bench = _assert_zero_overflow(mpage, "mobile-benchmark")
            mpage.click("#tabBtnGithub")
            mpage.wait_for_selector("#panel-github:not(.hidden)")
            ov_gh = _assert_zero_overflow(mpage, "mobile-github")

            assert not m_console, f"Mobile console errors: {m_console}"
            assert not m_page_err, f"Mobile page errors: {m_page_err}"
            summary["checks"]["mobile_390x844"] = {
                "overflow_auditor_px": ov_aud,
                "overflow_benchmark_px": ov_bench,
                "overflow_github_px": ov_gh,
                "console_and_page_errors": 0,
            }
            mctx.close()
        finally:
            browser.close()

    return summary


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("base", nargs="?", default="http://127.0.0.1:8080")
    parser.add_argument("--output", type=pathlib.Path, default=DEFAULT_OUT)
    gpu = parser.add_mutually_exclusive_group()
    gpu.add_argument("--no-gpu", action="store_true")
    gpu.add_argument("--gpu-proof", action="store_true",
                     help="Only test the bundled Vault on both viewports. Require real GPU inference.")
    args = parser.parse_args()
    if args.gpu_proof:
        with sync_playwright() as pw:
            browser = _launch_chromium(pw)
            try:
                res = verify_gpu_proof(browser, args.base, args.output)
            except RuntimeError as error:
                parser.exit(1, f"{error}\n")
            finally:
                browser.close()
    else:
        res = run_verification(args.base, args.output, live_gpu=not args.no_gpu)
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
