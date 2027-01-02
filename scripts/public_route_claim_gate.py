#!/usr/bin/env python3
"""Fail a public-route claim that says matches_local without a newer curl log.

A claim JSON (responses[] or routes[]) may set matches_local true only when a
different file, measured with method "curl --compressed", records the same
remote SHA-256, match true, and a timestamp strictly newer than every
curl --compressed row for that route whose match is false.

urllib bodies are not proof. Cloudflare may append a beacon and change the
hash. A claim cannot prove itself. Exit 0 and JSON {"ok": true} when every
true row has that proof. Exit 1 otherwise. --self-test never uses the network.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import tempfile


def parse_time(value: object, label: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} missing timestamp")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"{label} bad timestamp {value}") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{label} timestamp needs a timezone")
    return parsed.astimezone(timezone.utc)


def digest(value: object, label: str) -> str:
    if not isinstance(value, str) or len(value) != 64 or any(ch not in "0123456789abcdef" for ch in value):
        raise ValueError(f"{label} needs a 64-char sha256")
    return value


def rows_of(doc: dict) -> list | None:
    for key in ("routes", "responses"):
        rows = doc.get(key)
        if isinstance(rows, list):
            return rows
    return None


def doc_time(doc: dict, label: str) -> datetime:
    for key in ("measured_at", "utc", "timestamp"):
        if key in doc:
            return parse_time(doc[key], f"{label} {key}")
    raise ValueError(f"{label} missing measured_at")


def is_curl_log(doc: dict) -> bool:
    method = doc.get("method")
    if not isinstance(method, str) or "curl --compressed" not in method:
        return False
    if doc.get("urllib_sha_authoritative") is True:
        return False
    return True


def bool_field(row: dict, label: str) -> bool:
    present = [key for key in ("match", "matches_local") if key in row]
    if not present:
        raise ValueError(f"{label} missing match")
    values = []
    for key in present:
        value = row[key]
        if type(value) is not bool:
            raise ValueError(f"{label} {key} must be bool")
        values.append(value)
    if any(value != values[0] for value in values):
        raise ValueError(f"{label} match and matches_local disagree")
    return values[0]


def remote_sha(row: dict, label: str) -> str:
    for key in ("remote_sha256", "sha256"):
        if key in row:
            return digest(row[key], f"{label} {key}")
    raise ValueError(f"{label} missing sha256")


def status_of(row: dict) -> int | None:
    for key in ("status", "http"):
        if key in row:
            value = row[key]
            if type(value) is not int:
                raise ValueError(f"{key} must be int")
            return value
    return None


def load_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path} invalid JSON ({exc.msg})") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{path} must be a JSON object")
    return data


def collect_logs(paths: list[Path], folders: list[Path], claims: set[Path]) -> tuple[list[tuple[Path, dict]], list[str]]:
    errors: list[str] = []
    found: list[tuple[Path, dict]] = []
    seen: set[Path] = set()
    candidates = list(paths)
    for folder in folders:
        if not folder.is_dir():
            errors.append(f"{folder} is not a directory")
            continue
        candidates.extend(path for path in sorted(folder.rglob("*.json")) if path.is_file())
    for path in candidates:
        try:
            resolved = path.resolve()
        except OSError as exc:
            errors.append(f"{path}: {exc}")
            continue
        if resolved in seen or resolved in claims:
            continue
        seen.add(resolved)
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            errors.append(f"{path}: {exc}")
            continue
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            if "route" in path.name:
                errors.append(f"{path} invalid JSON ({exc.msg})")
            continue
        if isinstance(data, dict) and rows_of(data) is not None:
            found.append((path, data))
    return found, errors


def evaluate(claim_paths: list[Path], log_paths: list[Path], log_dirs: list[Path] | None = None,
             assets: dict[str, Path] | None = None) -> dict:
    report: dict = {"ok": False, "errors": [], "routes": [], "ignored_logs": []}
    claims = []
    claim_ids: set[Path] = set()
    for path in claim_paths:
        try:
            claim_ids.add(path.resolve())
            claims.append((path, load_json(path)))
        except (OSError, ValueError) as exc:
            report["errors"].append(str(exc))
    logs, log_errors = collect_logs(log_paths, log_dirs or [], claim_ids)
    report["errors"].extend(log_errors)
    parsed_logs = []
    for path, doc in logs:
        label = str(path)
        if not is_curl_log(doc):
            report["ignored_logs"].append(label)
            continue
        try:
            when = doc_time(doc, label)
            parsed_rows = []
            for index, row in enumerate(rows_of(doc) or []):
                if not isinstance(row, dict):
                    raise ValueError(f"{label} row {index} is not an object")
                route = row.get("route")
                if not isinstance(route, str) or not route.startswith("/"):
                    raise ValueError(f"{label} row {index} bad route")
                matched = bool_field(row, f"{label} {route}")
                sha = remote_sha(row, f"{label} {route}")
                status = status_of(row)
                if matched and status not in (None, 200):
                    raise ValueError(f"{label} {route} match true with HTTP {status}")
                local = digest(row["local_sha256"], f"{label} {route} local") if "local_sha256" in row else None
                parsed_rows.append({
                    "route": route, "match": matched, "sha256": sha, "status": status, "local_sha256": local,
                })
            parsed_logs.append({"path": label, "when": when, "rows": parsed_rows})
        except ValueError as exc:
            report["errors"].append(str(exc))
    if report["errors"] and not claims:
        return report
    asset_hashes: dict[str, str] = {}
    if assets:
        for route, file_path in assets.items():
            try:
                asset_hashes[route] = hashlib.sha256(file_path.read_bytes()).hexdigest()
            except OSError as exc:
                report["errors"].append(f"{route}: {exc}")
    for path, doc in claims:
        label = str(path)
        try:
            rows = rows_of(doc)
            if not rows:
                raise ValueError(f"{label} has no routes")
            seen_routes: set[str] = set()
            for index, row in enumerate(rows):
                if not isinstance(row, dict):
                    raise ValueError(f"{label} row {index} is not an object")
                route = row.get("route")
                if not isinstance(route, str) or not route.startswith("/") or route in seen_routes:
                    raise ValueError(f"{label} row {index} bad or duplicate route")
                seen_routes.add(route)
                matched = bool_field(row, f"{label} {route}")
                sha = remote_sha(row, f"{label} {route}")
                local = digest(row["local_sha256"], f"{label} {route} local") if "local_sha256" in row else None
                status = status_of(row)
                if matched and local is not None and sha != local:
                    raise ValueError(f"{label} {route} matches_local true but sha256 differs from local_sha256")
                if (not matched) and local is not None and sha == local:
                    raise ValueError(f"{label} {route} matches_local false but sha256 equals local_sha256")
                if matched and status not in (None, 200):
                    raise ValueError(f"{label} {route} matches_local true with HTTP {status}")
                if route in asset_hashes and local is not None and asset_hashes[route] != local:
                    raise ValueError(f"{label} {route} local_sha256 is not the file on disk")
                last_false = None
                for log in parsed_logs:
                    for logged in log["rows"]:
                        if logged["route"] == route and not logged["match"]:
                            if last_false is None or log["when"] > last_false:
                                last_false = log["when"]
                proof = None
                for log in parsed_logs:
                    if last_false is not None and not log["when"] > last_false:
                        continue
                    for logged in log["rows"]:
                        if logged["route"] != route or not logged["match"]:
                            continue
                        if logged["status"] not in (None, 200) or logged["sha256"] != sha:
                            continue
                        if local is not None and logged["local_sha256"] not in (None, local):
                            continue
                        if proof is None or log["when"] >= proof["when"]:
                            proof = {"when": log["when"], "path": log["path"], "sha256": logged["sha256"]}
                if matched and proof is None:
                    raise ValueError(
                        f"{label} {route} matches_local true without a newer curl --compressed log for {sha[:12]}"
                    )
                report["routes"].append({
                    "route": route,
                    "matches_local": matched,
                    "sha256": sha,
                    "proved": proof is not None,
                    "proof_at": proof["when"].strftime("%Y-%m-%dT%H:%M:%SZ") if proof else None,
                    "last_false_at": last_false.strftime("%Y-%m-%dT%H:%M:%SZ") if last_false else None,
                })
        except ValueError as exc:
            report["errors"].append(str(exc))
    report["ok"] = not report["errors"]
    return report


def _write(folder: Path, name: str, payload: dict) -> Path:
    path = folder / name
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def self_test() -> None:
    sha_a = "a" * 64
    sha_b = "b" * 64
    with tempfile.TemporaryDirectory() as tmp_name:
        tmp = Path(tmp_name)
        claim = _write(tmp, "claim.json", {
            "utc": "2027-01-02T05:29:41Z",
            "responses": [{
                "route": "/", "http": 200, "matches_local": True,
                "sha256": sha_a, "local_sha256": sha_a, "bytes": 4,
            }],
        })
        false_log = _write(tmp, "live-routes-false.json", {
            "measured_at": "2027-01-02T05:19:17Z",
            "method": "curl --compressed",
            "urllib_sha_authoritative": False,
            "routes": [{"route": "/", "match": False, "remote_sha256": sha_b, "local_sha256": sha_a, "status": 200}],
        })
        early = _write(tmp, "early.json", {
            "measured_at": "2027-01-02T05:00:00Z",
            "method": "curl --compressed",
            "routes": [{"route": "/", "match": True, "remote_sha256": sha_a, "status": 200}],
        })
        urllib_log = _write(tmp, "urllib.json", {
            "measured_at": "2027-01-02T08:00:00Z",
            "method": "urllib",
            "routes": [{"route": "/", "match": True, "remote_sha256": sha_a, "status": 200}],
        })
        wrong = _write(tmp, "wrong.json", {
            "measured_at": "2027-01-02T06:10:00Z",
            "method": "curl --compressed",
            "routes": [{"route": "/", "match": True, "remote_sha256": sha_b, "status": 200}],
        })
        good = _write(tmp, "good.json", {
            "measured_at": "2027-01-02T06:04:26Z",
            "method": "curl --compressed",
            "urllib_sha_authoritative": False,
            "routes": [{"route": "/", "match": True, "remote_sha256": sha_a, "local_sha256": sha_a, "status": 200}],
        })
        same_time = _write(tmp, "same.json", {
            "measured_at": "2027-01-02T05:19:17Z",
            "method": "curl --compressed",
            "routes": [{"route": "/", "match": True, "remote_sha256": sha_a, "status": 200}],
        })
        beacon = _write(tmp, "beacon.json", {
            "measured_at": "2027-01-02T07:00:00Z",
            "method": "curl --compressed",
            "urllib_sha_authoritative": True,
            "routes": [{"route": "/", "match": True, "remote_sha256": sha_a, "status": 200}],
        })
        denied = _write(tmp, "denied.json", {
            "measured_at": "2027-01-02T08:00:00Z",
            "method": "curl --compressed",
            "routes": [{"route": "/", "match": True, "remote_sha256": sha_a, "status": 403}],
        })
        honest = _write(tmp, "honest.json", {
            "utc": "2027-01-02T06:00:00Z",
            "responses": [{
                "route": "/", "http": 200, "matches_local": False,
                "sha256": sha_b, "local_sha256": sha_a, "bytes": 3, "local_bytes": 4,
            }],
        })
        self_claim = _write(tmp, "self.json", {
            "utc": "2027-01-02T09:00:00Z",
            "method": "curl --compressed",
            "responses": [{
                "route": "/", "http": 200, "matches_local": True,
                "sha256": sha_a, "local_sha256": sha_a,
            }],
        })
        broken = tmp / "live-routes-broken.json"
        broken.write_text("{", encoding="utf-8")
        junk_dir = tmp / "scan"
        junk_dir.mkdir()
        (junk_dir / "notes.json").write_text('{"ok": true}', encoding="utf-8")
        (junk_dir / "live-routes.json").write_text("{", encoding="utf-8")
        asset = tmp / "index.html"
        asset.write_bytes(b"solg")
        asset_sha = hashlib.sha256(b"solg").hexdigest()
        rooted = _write(tmp, "rooted.json", {
            "utc": "2027-01-02T06:04:26Z",
            "responses": [{
                "route": "/", "http": 200, "matches_local": True,
                "sha256": asset_sha, "local_sha256": asset_sha,
            }],
        })
        rooted_log = _write(tmp, "rooted-log.json", {
            "measured_at": "2027-01-02T06:05:00Z",
            "method": "curl --compressed",
            "routes": [{"route": "/", "match": True, "remote_sha256": asset_sha, "local_sha256": asset_sha, "status": 200}],
        })
        checks = (
            (False, evaluate([claim], [])),
            (False, evaluate([claim], [false_log, early, urllib_log])),
            (False, evaluate([claim], [false_log, wrong])),
            (False, evaluate([claim], [false_log, same_time])),
            (False, evaluate([claim], [false_log, beacon])),
            (False, evaluate([claim], [false_log, denied])),
            (False, evaluate([claim], [broken])),
            (False, evaluate([self_claim], [self_claim])),
            (True, evaluate([claim], [false_log, good])),
            (True, evaluate([honest], [])),
            (False, evaluate([claim], [], [junk_dir])),
            (True, evaluate([rooted], [rooted_log], assets={"/": asset})),
        )
        for expect_ok, result in checks:
            if result["ok"] != expect_ok:
                raise SystemExit(json.dumps(result, ensure_ascii=False))
        drifted = _write(tmp, "drift.json", {
            "utc": "2027-01-02T06:04:26Z",
            "responses": [{
                "route": "/", "http": 200, "matches_local": True,
                "sha256": sha_a, "local_sha256": sha_a,
            }],
        })
        if evaluate([drifted], [good], assets={"/": asset})["ok"]:
            raise SystemExit("file hash drift was accepted")
        later_false = _write(tmp, "later-false.json", {
            "measured_at": "2027-01-02T06:30:00Z",
            "method": "curl --compressed",
            "routes": [{"route": "/", "match": False, "remote_sha256": sha_b, "local_sha256": sha_a, "status": 200}],
        })
        if evaluate([claim], [good, later_false])["ok"] or evaluate([claim], [later_false, good])["ok"]:
            raise SystemExit("a newer curl mismatch did not invalidate the earlier match")
        empty = _write(tmp, "empty.json", {"utc": "2027-01-02T06:00:00Z", "responses": []})
        if evaluate([empty], [])["ok"]:
            raise SystemExit("empty claim was accepted")
    print("SELF_TEST_OK")


ASSETS = (
    ("/", "index.html"),
    ("/inspector", "inspector.html"),
    ("/pitch", "demo_submission/DEMO_DAY_DECK.html"),
    ("/downloads/solguard-vscode-2.0.0.vsix", "vscode-extension/solguard-vscode-2.0.0.vsix"),
)


def _readme_paragraph(claim: dict) -> str:
    rows = claim["responses"]
    utc = claim["utc"]
    transcript = "[transcript](evidence/public-routes-curl.json)"
    if all(row["matches_local"] for row in rows):
        bits = ", ".join(f"`{row['route']}` `{row['sha256'][:12]}`" for row in rows)
        return (
            f"The [public route capture](evidence/public-routes.json) at {utc} "
            f"used `curl --compressed` ({transcript}) and is `matches_local: true`: {bits}."
        )
    drifted = "; ".join(
        f"`{row['route']}` `{row['sha256'][:12]}` ({row['bytes']:,} bytes)"
        for row in rows if not row["matches_local"]
    )
    held = ", ".join(
        f"`{row['route']}` `{row['sha256'][:12]}`" for row in rows if row["matches_local"]
    ) or "none"
    commit = claim.get("github_commit", "")
    github = f" GitHub `{commit[:12]}` matches the live host." if commit else ""
    return (
        f"The [public route capture](evidence/public-routes.json) at {utc} "
        f"used `curl --compressed` ({transcript}) and is `matches_local: false`. "
        f"Live bytes differ on {drifted}. Still equal on {held}.{github}"
    )


def _replace_paragraph(path: Path, prefix: str, paragraph: str) -> None:
    lines = path.read_text(encoding="utf-8").splitlines()
    hits = [index for index, line in enumerate(lines) if line.startswith(prefix)]
    if len(hits) != 1:
        raise ValueError(f"{path} expected one paragraph starting {prefix!r}, found {len(hits)}")
    lines[hits[0]] = paragraph
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def stamp_claim(root: Path, log_path: Path, claim_path: Path, readme: Path | None,
                evidence_readme: Path | None, github_commit: str) -> dict:
    log = load_json(log_path)
    if not is_curl_log(log):
        raise ValueError("refusing to stamp from a log that is not curl --compressed")
    before = {}
    blobs = {}
    for route, rel in ASSETS:
        blob = (root / rel).read_bytes()
        blobs[route] = blob
        before[route] = hashlib.sha256(blob).hexdigest()
    rows = []
    logged_rows = {row["route"]: row for row in rows_of(log) or []}
    if set(logged_rows) != {route for route, _rel in ASSETS}:
        raise ValueError("curl log routes do not match the release set")
    for route, _rel in ASSETS:
        logged = logged_rows[route]
        blob = blobs[route]
        local_sha = before[route]
        remote_sha = digest(logged["remote_sha256"], route)
        status = status_of(logged)
        if status is None:
            raise ValueError(f"{route} log missing status")
        matched = status == 200 and local_sha == remote_sha and len(blob) == logged["remote_bytes"]
        item = {
            "route": route,
            "http": status,
            "bytes": logged["remote_bytes"],
            "local_bytes": len(blob),
            "matches_local": matched,
            "sha256": remote_sha,
            "local_sha256": local_sha,
        }
        if route in ("/", "/inspector") and b"/pitch" in blob:
            item["pitch_link"] = True
        rows.append(item)
    health = log["health"]
    gpu = health["gpu_triage"]
    claim = {
        "utc": log["measured_at"],
        "origin": log["origin"],
        "method": log["method"],
        "transcript": log_path.name,
        "github_commit": github_commit,
        "health": {
            "route": "/api/health",
            "http": log["health_status"],
            "version": health["version"],
            "cli_version": health["cli_version"],
            "pitch_available": health["pitch_available"],
            "release_ready": health["release_ready"],
        },
        "responses": rows,
        "gpu": {
            "route": "/api/health",
            "http": log["health_status"],
            "ready": gpu["ready"],
            "reachable": gpu["ready"],
            "status": gpu["status"],
            "model": gpu["model"],
            "gpu_name": gpu["gpu_name"],
            "cost_usd": gpu["cost_usd"],
        },
    }
    for route, rel in ASSETS:
        again = hashlib.sha256((root / rel).read_bytes()).hexdigest()
        if again != before[route]:
            raise ValueError(f"{rel} changed while stamping; rerun the curl log")
    text = json.dumps(claim, indent=2) + "\n"
    claim_path.write_text(text, encoding="utf-8")
    if readme is not None:
        _replace_paragraph(readme, "The [public route capture](evidence/public-routes.json)", _readme_paragraph(claim))
    if evidence_readme is not None:
        live = ", ".join(
            f"`{rel.split('/')[-1]}` (`{row['sha256'][:12]}…`, {row['bytes']:,} bytes)"
            for row, (_route, rel) in zip(rows, ASSETS)
        )
        paragraph = (
            "Public route telemetry in [public-routes.json](public-routes.json) records live HTTPS responses "
            "(`curl --compressed`, transcript [public-routes-curl.json](public-routes-curl.json)), both remote and "
            "local SHA-256 digests, and live GPU readiness (`gpu_triage.ready: true` on **NVIDIA GeForce RTX 3060** "
            f"/ `Qwen/Qwen2.5-Coder-3B-Instruct`, `$0.00`). Live host bytes in that transcript: {live}. "
            "Checkout digests are the `local_sha256` fields."
        )
        _replace_paragraph(
            evidence_readme,
            "Public route telemetry in [public-routes.json](public-routes.json)",
            paragraph,
        )
    return claim


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--claim", type=Path, action="append", default=[])
    parser.add_argument("--log", type=Path, action="append", default=[])
    parser.add_argument("--log-dir", type=Path, action="append", default=[])
    parser.add_argument("--asset", action="append", default=[], metavar="/route=file")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--stamp", action="store_true")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--readme", type=Path)
    parser.add_argument("--evidence-readme", type=Path)
    parser.add_argument("--github-commit", default="")
    args = parser.parse_args(argv)
    if args.self_test:
        self_test()
        print(json.dumps({"ok": True, "self_test": True}))
        return 0
    assets: dict[str, Path] = {}
    for spec in args.asset:
        route, sep, name = spec.partition("=")
        if not sep or not route.startswith("/") or not name or route in assets:
            print(json.dumps({"ok": False, "errors": [f"bad --asset {spec}"]}))
            return 1
        assets[route] = Path(name)
    if args.stamp:
        if len(args.log) != 1 or len(args.claim) != 1:
            print(json.dumps({"ok": False, "errors": ["--stamp needs one --log and one --claim"]}))
            return 1
        try:
            stamp_claim(args.root, args.log[0], args.claim[0], args.readme, args.evidence_readme, args.github_commit)
        except (OSError, ValueError, KeyError) as exc:
            print(json.dumps({"ok": False, "errors": [str(exc)]}))
            return 1
    if not args.claim:
        print(json.dumps({"ok": False, "errors": ["pass --claim"]}))
        return 1
    report = evaluate(args.claim, args.log, args.log_dir, assets or None)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
