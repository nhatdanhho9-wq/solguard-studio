#!/usr/bin/env python3
"""Live UI checks for a deployed authority inspector. No RPC fixtures."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import time
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit

from playwright.sync_api import sync_playwright, expect


def download(page):
    """Read the actual browser download and compare its identity with the rendered read."""
    with page.expect_download() as event:
        page.get_by_role("button", name="Save JSON").click()
    payload = json.loads(event.value.path().read_text())
    assert payload["ok"] and payload["network"] == "mainnet"
    assert payload["slot"] > 0
    assert event.value.suggested_filename == f"solguard-{payload['address']}-{payload['slot']}.json"
    expect(page.locator("#account")).to_have_text(payload["address"])
    expect(page.locator("#timing")).to_have_text(
        f"Finalized slot {payload['slot']:,} · {payload['latency_ms']} ms")
    expect(page.locator("#facts")).to_contain_text(payload["sol_formatted"])
    expect(page.locator("#explorer")).to_have_attribute("href", "https://explorer.solana.com/address/" + payload["address"])
    for key in ("owner", "program_data"):
        if key in payload:
            link = page.locator("#facts a").filter(has_text=payload[key])
            expect(link).to_have_attribute("href", "https://explorer.solana.com/address/" + payload[key])
    assert parse_qs(urlsplit(page.url).query)["address"] == [payload["address"]]
    return payload


def check_clipboard(page, expected):
    """Paste into a separate local tab without clipboard API grants or an external PR."""
    pad = page.context.new_page()
    try:
        pad.set_content("<textarea autofocus></textarea>")
        pad.locator("textarea").click()
        pad.keyboard.press("Control+v")
        expect(pad.locator("textarea")).to_have_value(expected)
    finally:
        pad.close()
        page.bring_to_front()


def live_link(page, reads, address, **filters):
    """Check the exact link, including the absence of any unrelated query or fragment."""
    start = len(reads)
    previous = page.url
    expected = urljoin(previous, "/inspector") + "?" + urlencode({"address": address, **filters})
    button = page.get_by_role("button", name="Copy live link")
    if page.viewport_size["width"] < 600:
        button.tap()
    else:
        button.press("Enter")
    expect(page.locator("#copyLink")).to_have_text("Link copied")
    check_clipboard(page, expected)
    assert page.url == previous and len(reads) == start
    return expected


def markdown(page, payload, group="", *, role_address=""):
    """Match every row in the PR attachment against the JSON from the same read."""
    with page.expect_download() as event:
        page.get_by_role("button", name="Save Markdown").click()
    suffix = "-address-" + role_address if role_address else ("-" + group if group else "")
    name = f"solguard-{payload['address']}-{payload['slot']}{suffix}.md"
    assert event.value.suggested_filename == name
    content = event.value.path().read_text()
    lines = content.splitlines()

    def link(address):
        return f"[{address}](https://explorer.solana.com/address/{address})"

    assert "## Solana Mainnet · " + payload["kind"] in lines
    assert "- Account " + link(payload["address"]) in lines
    assert f"- Finalized slot {payload['slot']}" in lines
    assert [line for line in lines if line.startswith("- Filtered by address ")] == (
        ["- Filtered by address " + link(role_address)] if role_address else [])
    if "program_data" in payload:
        assert "- ProgramData " + link(payload["program_data"]) in lines
        assert f"- ProgramData read slot {payload['program_data_slot']}" in lines
        assert ("- Retried the ProgramData read once with the same minimum slot." in lines) == bool(payload["program_data_retries"])
        assert f"- Last modified slot {payload['deployment_slot']}" in lines
    expected = []
    for role in payload["authorities"]:
        if (not group or role["group"] == group) and (not role_address or role["address"] == role_address):
            value = link(role["address"]) if role["address"] else role["state"]
            expected.append(f"| {role['label']} | {role['group']}.{role['field']} | {value} |")
    assert f"- Included fields {len(expected)} of {len(payload['authorities'])}" in lines
    assert [line for line in lines if line.startswith("|")] == [
        "| Role | RPC field | Address or state |", "| --- | --- | --- |", *expected]
    page.get_by_role("button", name="Copy for PR").click()
    expect(page.locator("#copy")).to_have_text("Copied")
    check_clipboard(page, content)
    return content


def check_roles(page, roles):
    """Check label, source and address together, even if several roles share one key."""
    expected = Counter((r["address"] or r["state"], r["label"], r["group"] + "." + r["field"])
                       for r in roles)
    actual = Counter()
    for node in page.locator("#branches .node").all():
        if node.locator("a").count():
            key = node.locator("a").inner_text()
            expect(node.locator("a")).to_have_attribute("href", "https://explorer.solana.com/address/" + key)
        else:
            key = {"No address set": "Unset", "Data unavailable": "Unavailable"}[node.locator("strong").inner_text()]
        labels = node.locator(".roles span").all_text_contents()
        rows = node.locator("details .sources > div").evaluate_all("""rows => rows.map(row =>
            [row.querySelector("dt").textContent, row.querySelector("dd code").textContent])""")
        assert labels == [label for label, _ in rows], (labels, rows)
        for label, field in rows:
            actual[key, label, field] += 1
    assert actual == expected, (actual - expected, expected - actual)


def check_shared_fields(page, snapshot, mobile, destination):
    """Expand the largest address group and match the visible pairs to the saved read."""
    counts = Counter(r["address"] for r in snapshot["authorities"] if r["address"])
    address, count = counts.most_common(1)[0]
    assert count > 1
    group = page.locator("#branches .node").filter(has=page.get_by_text(address, exact=True))
    summary = group.locator("summary")
    expect(summary).to_have_text(f"RPC fields ({count})")
    if mobile:
        summary.tap()
    else:
        summary.press("Enter")
    expect(group.locator(".roles")).to_be_hidden()
    expect(group.locator("dt:visible")).to_have_count(count)
    expect(group.locator("dd code:visible")).to_have_count(count)
    check_roles(page, snapshot["authorities"])
    group.evaluate("node => node.scrollIntoView({block:'center'})")
    expect(group).to_be_in_viewport(ratio=1)
    assert page.evaluate("document.documentElement.scrollWidth === window.innerWidth")
    page.screenshot(path=destination)
    summary.click()
    expect(group.locator(".roles")).to_be_visible()
    expect(group.locator(".sources")).to_be_hidden()
    return count


def capture(page, destination, *, show_extensions=False):
    if show_extensions:
        page.locator("#extensions").scroll_into_view_if_needed()
        expect(page.locator("#extensions")).to_be_in_viewport(ratio=1)
    else:
        page.evaluate("window.scrollTo(0,0)")
    overflow = page.evaluate("document.documentElement.scrollWidth - window.innerWidth")
    assert overflow == 0, (destination, overflow)
    page.screenshot(path=destination)
    return overflow


def check_extension_filters(page, snapshot, mobile):
    """Use the sidebar on an existing read. Require a single consistent slot."""
    scope = page.get_by_label("Filter authority fields")
    buttons = page.locator("#extensions button")
    names = [name for name in snapshot["extensions"]
             if any(r["group"] == name for r in snapshot["authorities"])]
    expect(buttons.locator("code")).to_have_text(names)
    assert "transferHook" in names
    timing = page.locator("#timing").inner_text()
    for index, name in enumerate(names):
        button = buttons.nth(index)
        roles = [r for r in snapshot["authorities"] if r["group"] == name]
        expect(button.locator("span")).to_have_text("1 field" if len(roles) == 1 else f"{len(roles)} fields")
        if mobile:
            button.tap()
            expect(scope).to_be_focused()
            expect(scope).to_be_in_viewport()
        else:
            button.click()
        expect(scope).to_have_value(name)
        expect(button).to_have_attribute("aria-pressed", "true")
        expect(page.locator('#extensions button[aria-pressed="true"]')).to_have_count(1)
        expect(page.locator("#branches details[open] code")).to_have_count(len(roles))
        expect(page.locator("#timing")).to_have_text(timing)
        assert parse_qs(urlsplit(page.url).query)["group"] == [name]
        check_roles(page, roles)
    # Activate the same extension again to show the entire mint.
    buttons.last.press("Enter")
    expect(scope).to_have_value("")
    expect(page.locator('#extensions button[aria-pressed="true"]')).to_have_count(0)
    assert "group" not in parse_qs(urlsplit(page.url).query)
    check_roles(page, snapshot["authorities"])
    return names


def check_address_filters(page, snapshot, reads, destination):
    """Select each distinct address and verify the rows on screen, in Markdown and on reload."""
    scope = page.get_by_label("Filter authority fields")
    counts = Counter(r["address"] for r in snapshot["authorities"] if r["address"])
    shared, count = counts.most_common(1)[0]
    assert 1 < count < len(snapshot["authorities"])
    options = scope.locator('optgroup[label="By address"] option')
    assert options.evaluate_all("items => items.map(item => item.title)") == list(counts)
    start = len(reads)
    scope.select_option("transferHook")
    scope.press("End")
    expect(scope).to_have_value("address-" + list(counts)[-1])
    scope.press("Home")
    expect(scope).to_have_value("")
    assert parse_qs(urlsplit(page.url).query) == {"address": [snapshot["address"]]}
    scope.select_option("transferHook")
    for key in sorted(counts, key=counts.get):
        scope.select_option("address-" + key)
        assert parse_qs(urlsplit(page.url).query) == {"address": [snapshot["address"]], "roleAddress": [key]}
        expect(page.locator('#extensions button[aria-pressed="true"]')).to_have_count(0)
        expect(page.locator("#branches details[open] code")).to_have_count(counts[key])
        expect(page.locator("#counts")).to_have_text(
            f"{counts[key]} of {len(snapshot['authorities'])} fields · 1 address")
        check_roles(page, [role for role in snapshot["authorities"] if role["address"] == key])
    scope.select_option("address-" + shared)
    address_url = live_link(page, reads, snapshot["address"], roleAddress=shared)
    assert address_url == page.url
    page.evaluate("window.scrollTo(0,0)")
    expect(page.locator("#branches a")).to_be_visible()
    assert page.evaluate("document.documentElement.scrollWidth === window.innerWidth")
    page.screenshot(path=destination, full_page=True)
    report = markdown(page, snapshot, role_address=shared)
    assert download(page) == snapshot
    assert len(reads) == start, reads[start:]
    page.reload(wait_until="networkidle")
    expect(scope).to_have_value("address-" + shared, timeout=25000)
    fresh = download(page)
    assert page.url == address_url and len(reads) == start + 1
    check_roles(page, [r for r in fresh["authorities"] if r["address"] == shared])
    page.locator('#extensions button[value="transferHook"]').click()
    assert parse_qs(urlsplit(page.url).query) == {"address": [snapshot["address"]], "group": ["transferHook"]}
    scope.select_option("address-" + shared)
    assert len(reads) == start + 1
    return report, {"role_address_url": address_url, "role_address_fields": count,
                    "address_filters_checked": len(counts), "extra_address_filter_reads": len(reads) - start - 1,
                    "address_reload_slot": fresh["slot"]}


def exercise(browser, base, folder, width, height, evidence=None, require_studio=False):
    folder.mkdir(exist_ok=True, parents=True)
    size = f"{width}x{height}"
    context = browser.new_context(viewport={"width": width, "height": height},
                                  is_mobile=width < 600, has_touch=width < 600)
    page = context.new_page()
    errors = []
    reads = []
    page.on("request", lambda req: reads.append(req.url) if urlsplit(req.url).path == "/api/inspect-rpc" else None)
    page.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    health = page.goto(base.rstrip("/") + "/api/health")
    assert health.status == 200 and health.json()["ok"] is True
    info = health.json()
    service = info["service"]
    if require_studio:
        assert service == "solguard-stvn" and info["inspector_enabled"] is True, info
        assert info["version"].startswith("2."), info["version"]
    start = time.monotonic()
    response = page.goto(base.rstrip("/") + "/inspector?via=demo#review", wait_until="networkidle")
    assert response.status == 200
    expect(page.locator("#title")).to_contain_text("PYUSD", timeout=25000)
    address = page.locator("#account").inner_text()
    field = page.get_by_label("Solana account address")
    scope = page.get_by_label("Filter authority fields")
    hook_button = page.locator('#extensions button[value="transferHook"]')
    hook_button.click()
    expect(page.locator("#branches details[open] code")).to_have_count(2)
    assert "via=demo" in page.url and page.url.endswith("#review")
    initial_slot = download(page)["slot"]
    filtered_url = live_link(page, reads, address, group="transferHook")
    before_open = len(reads)
    page.goto(filtered_url, wait_until="networkidle")
    expect(scope).to_have_value("transferHook", timeout=25000)
    link_open_reads = len(reads) - before_open
    assert link_open_reads == 1 and page.url == filtered_url
    expect(hook_button).to_have_attribute("aria-pressed", "true")
    expect(page.locator("#branches")).to_contain_text("transferHook.programId")
    filtered_export = download(page)
    hook = [r for r in filtered_export["authorities"] if r["group"] == "transferHook"]
    assert len(hook) == 2 < len(filtered_export["authorities"])
    check_roles(page, hook)
    if evidence:
        capture(page, folder / f"inspector-transfer-hook-{size}.png")
    elif width < 600:
        capture(page, folder / f"inspector-extensions-{size}.png", show_extensions=True)
    filtered_md = markdown(page, filtered_export, "transferHook")
    scope.select_option("")
    expect(hook_button).to_have_attribute("aria-pressed", "false")
    check_roles(page, filtered_export["authorities"])
    markdown(page, filtered_export)
    assert "group" not in parse_qs(urlsplit(page.url).query)
    assert reads
    start_count = len(reads)
    checked_extensions = check_extension_filters(page, filtered_export, width < 600)
    assert download(page) == filtered_export, "Filtering changed the saved account read"
    filter_reads = len(reads) - start_count
    assert filter_reads == 0, reads[start_count:]
    scope.select_option("transferHook")
    expect(hook_button).to_have_attribute("aria-pressed", "true")
    page.get_by_role("button", name="Jupiter v6").click()
    expect(page.locator("#title")).to_contain_text("Jupiter v6", timeout=25000)
    expect(page.locator("#branches a")).to_be_visible()
    expect(page.locator("#facts")).to_contain_text("ProgramData read slot")
    expect(page.locator("#facts")).to_contain_text("45 bytes")
    expect(scope).to_be_hidden()
    expect(page.locator("#extensions button")).to_have_count(0)
    assert "group" not in parse_qs(urlsplit(page.url).query)
    jupiter = download(page)
    assert jupiter["program_data_retries"] in (0, 1)
    if jupiter["program_data_retries"]:
        expect(page.locator("#facts")).to_contain_text("Once with the same minimum slot")
    assert jupiter["program_data_header_bytes"] == 45
    assert jupiter["program_data_slot"] >= jupiter["slot"]
    assert jupiter["deployment_slot"] <= jupiter["program_data_slot"]
    expect(page.locator("#facts")).to_contain_text("Last modified slot")
    expect(page.locator("#facts")).to_contain_text(str(jupiter["deployment_slot"]))
    check_roles(page, jupiter["authorities"])
    program_link = live_link(page, reads, jupiter["address"])
    if evidence:
        capture(page, folder / f"inspector-program-{size}.png")
    program_md = markdown(page, jupiter)
    program = page.locator("#timing").inner_text()
    page.go_back()
    expect(page.locator("#report")).to_be_visible(timeout=25000)
    expect(field).to_have_value(address)
    expect(scope).to_have_value("transferHook")
    assert page.url == filtered_url
    page.go_forward()
    expect(page.locator("#report")).to_be_visible(timeout=25000)
    expect(field).to_have_value(jupiter["address"])
    expect(page.locator("#account")).to_have_text(jupiter["address"])
    field.click()
    field.press("Control+a")
    page.keyboard.type("invalid")
    field.press("Enter")
    expect(page.locator("#message")).to_contain_text("Base58")
    expect(page.locator("#report")).to_be_hidden()
    field.press("Control+a")
    page.keyboard.type(address)
    page.get_by_role("button", name="Inspect").click()
    expect(page.locator("#title")).to_contain_text("Token-2022", timeout=25000)
    expect(page.locator("#branches")).to_contain_text("Permanent delegate")
    page.locator("summary").first.click()
    expect(page.locator("details[open] code").first).to_have_text("mint.mintAuthority")
    page.locator("summary").first.click()
    snapshot = download(page)
    assert snapshot["address"] == address
    assert snapshot["slot"] > 0
    assert snapshot["extensions_available"]
    assert "permanentDelegate" in snapshot["extensions"]
    expect(scope).to_have_value("")
    expect(page.locator("#facts")).to_contain_text(snapshot["supply_formatted"])
    check_roles(page, snapshot["authorities"])
    start_count = len(reads)
    pairs = check_shared_fields(page, snapshot, width < 600, folder / f"inspector-fields-{size}.png")
    expansion_reads = len(reads) - start_count
    assert expansion_reads == 0, reads[start_count:]
    assert download(page) == snapshot
    frames = page.evaluate("""async () => {
        const times = [];
        while (times.length < 16) times.push(await new Promise(requestAnimationFrame));
        return times;
    }""")
    overflow = capture(page, folder / f"inspector-{size}.png")
    report_bottom = page.locator("#report").evaluate("n => Math.ceil(n.getBoundingClientRect().bottom)")
    if width == 1440:
        assert report_bottom <= height, (report_bottom, height)
    snapshot_md = markdown(page, snapshot)
    unfiltered_link = live_link(page, reads, snapshot["address"])
    mint_url, mint_timing = page.url, page.locator("#timing").inner_text()
    address_md, address_checks = check_address_filters(
        page, snapshot, reads, folder / f"inspector-address-{width}-full.png")
    result = {"viewport": [width, height], "url": mint_url, "status": response.status,
              "service": service, "version": info.get("version"), "health_status": health.status,
              "report_bottom_px": report_bottom, "mint_slot": snapshot["slot"], "program_slot": jupiter["slot"],
              "program": program, "mint": mint_timing,
              "program_data_slot": jupiter["program_data_slot"], "header_bytes": jupiter["program_data_header_bytes"],
              "program_data_retries": jupiter["program_data_retries"],
              "group_url": filtered_url, "filtered_fields": len(hook),
              "live_links_checked": [filtered_url, program_link, unfiltered_link, address_checks["role_address_url"]],
              "slot_before_link_open": initial_slot, "link_open_reads": link_open_reads,
              "filtered_slot": filtered_export["slot"],
              "markdown_rows_checked": [len(hook), len(filtered_export["authorities"]),
                                        len(jupiter["authorities"]), len(snapshot["authorities"]),
                                        address_checks["role_address_fields"]],
              "filtered_export_fields": len(filtered_export["authorities"]),
              "extension_filters_checked": checked_extensions, "extra_filter_reads": filter_reads,
              "shared_role_pairs": pairs, "extra_expansion_reads": expansion_reads, **address_checks,
              "idle_raf_hz": round(15000 / (frames[-1] - frames[0]), 1),
              "extensions": len(snapshot["extensions"]), "fields": len(snapshot["authorities"]),
              "overflow_px": overflow, "console_and_page_errors": errors, "classic_mints": {}}
    for symbol in ("BONK", "USDC"):
        page.get_by_role("button", name=symbol, exact=True).click()
        expect(page.locator("#title")).to_have_text(symbol + " · SPL Token Mint", timeout=25000)
        assert "roleAddress" not in parse_qs(urlsplit(page.url).query)
        expect(scope).to_be_hidden()
        expect(page.locator("#extensions")).to_be_hidden()
        classic = download(page)
        assert [r["field"] for r in classic["authorities"]] == ["mintAuthority", "freezeAuthority"]
        check_roles(page, classic["authorities"])
        markdown(page, classic)
        result["classic_mints"][symbol] = {"slot": classic["slot"],
            "states": [r["state"] for r in classic["authorities"]]}
        result["markdown_rows_checked"].append(len(classic["authorities"]))
    result["clipboard_matches"] = len(result["markdown_rows_checked"])
    result["elapsed_ms"] = round((time.monotonic()-start)*1000)
    assert not errors, errors
    context.close()
    print(json.dumps(result, ensure_ascii=False), flush=True)
    if evidence:
        evidence.mkdir(exist_ok=True, parents=True)
        for name, data, report in [("pyusd", snapshot, snapshot_md), ("jupiter-v6", jupiter, program_md),
                                  ("transfer-hook", filtered_export, filtered_md)]:
            (evidence / f"inspector-{name}.json").write_text(json.dumps(data, indent=2) + "\n")
            (evidence / f"inspector-{name}.md").write_text(report)
        (evidence / "inspector-address.md").write_text(address_md)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("base")
    parser.add_argument("--proxy")
    parser.add_argument("--require-studio", action="store_true", help="Require integrated Studio v2 health")
    parser.add_argument("--output", type=Path, default=Path("screenshots"))
    parser.add_argument("--evidence", type=Path, help="Save desktop JSON and Markdown downloads for three mainnet views")
    args = parser.parse_args()
    # Match verify.sh on the shared VM, preserving any explicit browser path.
    if os.access("/root/.cache/ms-playwright", os.X_OK) and not (Path.home() / ".cache/ms-playwright").is_dir():
        os.environ.setdefault("PLAYWRIGHT_BROWSERS_PATH", "/root/.cache/ms-playwright")
    with sync_playwright() as pw:
        browser = pw.chromium.launch(proxy={"server": args.proxy} if args.proxy else None)
        try:
            for width, height in [(1440, 900), (390, 844)]:
                exercise(browser, args.base, args.output, width, height,
                         args.evidence if width == 1440 else None, args.require_studio)
        finally:
            browser.close()
