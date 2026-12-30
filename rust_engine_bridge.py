#!/usr/bin/env python3
"""Python bridge to the compiled Rust syn 2.0 SolGuard AST engine (`solguard-ast`)."""
from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
from typing import Any, Dict, List, Optional

ROOT = pathlib.Path(__file__).resolve().parent


def find_rust_engine_bin() -> Optional[str]:
    """Locate the compiled `solguard-ast` binary across repo build and persistent arsenal."""
    env_bin = os.environ.get("SOLGUARD_AST_BIN", "").strip()
    candidates = [
        env_bin,
        str(ROOT / "rust_engine" / "target" / "release" / "solguard-ast"),
        "/opt/evo-arsenal/bin/solguard-ast",
        shutil.which("solguard-ast") or "",
        str(ROOT / "rust_engine" / "target" / "debug" / "solguard-ast"),
    ]
    for cand in candidates:
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def _run_bin(args: List[str], stdin_data: Optional[str] = None, timeout: int = 30) -> subprocess.CompletedProcess:
    bin_path = find_rust_engine_bin()
    if not bin_path:
        raise FileNotFoundError(
            "Compiled `solguard-ast` binary not found. Build with `cargo build --release` in rust_engine/."
        )
    return subprocess.run(
        [bin_path, *args],
        input=stdin_data,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def _coerce_project_files(files_or_dir: Any) -> Optional[List[Dict[str, str]]]:
    if isinstance(files_or_dir, (str, os.PathLike)):
        return None
    out: List[Dict[str, str]] = []
    if isinstance(files_or_dir, dict):
        for k, v in files_or_dir.items():
            out.append({"filename": str(k), "source": str(v)})
        return out
    if isinstance(files_or_dir, (list, tuple)):
        for item in files_or_dir:
            if isinstance(item, dict):
                name = str(item.get("filename") or item.get("path") or item.get("name") or "lib.rs")
                src = str(item.get("source") if item.get("source") is not None else item.get("content", ""))
                out.append({"filename": name, "source": src})
            elif isinstance(item, (tuple, list)) and len(item) >= 2:
                out.append({"filename": str(item[0]), "source": str(item[1])})
        return out
    raise TypeError(f"Unsupported input type for audit_with_rust_engine: {type(files_or_dir)!r}")


def audit_with_rust_engine(
    files_or_dir: Any,
    fmt: str = "json",
    timeout: int = 30,
    *,
    source_root: Optional[str] = None,
) -> Any:
    """Run compiled Rust syn 2.0 AST audit on a path or in-memory file mapping.

    `source_root` is the on-disk directory that relative filenames are joined
    to before reading Cargo.toml. Directory scans already carry that path.
    """
    in_mem = _coerce_project_files(files_or_dir)
    if in_mem is None:
        proc = _run_bin(["scan", os.fspath(files_or_dir), "--format", fmt], timeout=timeout)
    else:
        payload_obj: Dict[str, Any] = {"files": in_mem}
        if source_root:
            payload_obj["source_root"] = os.fspath(source_root)
        payload = json.dumps(payload_obj, ensure_ascii=False)
        proc = _run_bin(["scan-stdin", "--format", fmt], stdin_data=payload, timeout=timeout)
    if proc.returncode not in (0, 1):
        raise RuntimeError(f"solguard-ast failed (rc={proc.returncode}): {proc.stderr.strip()}")
    if fmt in ("json", "sarif"):
        return json.loads(proc.stdout)
    return proc.stdout


def audit_source_with_rust_engine(source: str, filename: str = "lib.rs") -> Dict[str, Any]:
    return audit_with_rust_engine({filename: source}, fmt="json")


def extract_account_graph(files_or_dir: Any) -> Dict[str, Any]:
    report = audit_with_rust_engine(files_or_dir, fmt="json")
    return report.get("account_graph", {"structs": [], "instructions": [], "edges": []})


def get_rust_engine_rules() -> List[Dict[str, Any]]:
    proc = _run_bin(["rules", "--format", "json"])
    if proc.returncode != 0:
        raise RuntimeError(f"solguard-ast rules failed: {proc.stderr.strip()}")
    return json.loads(proc.stdout)
