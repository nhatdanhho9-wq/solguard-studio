#!/usr/bin/env python3
"""The installed extension can scan with the Python modules inside the VSIX."""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import tempfile
import unittest
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
VSIX = ROOT / "vscode-extension" / "solguard-vscode-2.0.0.vsix"
MODULES = (
    "auditor.py",
    "patch_suggester.py",
    "rust_engine_bridge.py",
    "rust_ast.py",
)


class TestVsixBundlesAuditor(unittest.TestCase):
    def test_archive_matches_repo_modules(self) -> None:
        self.assertTrue(VSIX.is_file(), VSIX)
        with zipfile.ZipFile(VSIX) as archive:
            self.assertIsNone(archive.testzip())
            readme = archive.read("extension/README.md")
            self.assertIn(b"solguard.cliDir", readme)
            self.assertIn(b"The VSIX bundles", readme)
            self.assertNotIn(b"does not bundle", readme)
            self.assertNotIn(b"needs Python 3.11+ and a local checkout", readme)
            self.assertNotIn(b"separate from the VSIX", readme)
            for name in MODULES:
                self.assertEqual(
                    archive.read(f"extension/{name}"),
                    (ROOT / name).read_bytes(),
                    name,
                )

    def test_resolver_prefers_cli_dir_then_workspace_then_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            staging = pathlib.Path(temp)
            with zipfile.ZipFile(VSIX) as archive:
                archive.extractall(staging)
            extension_dir = staging / "extension"
            empty = staging / "empty-workspace"
            empty.mkdir()
            checkout = staging / "checkout"
            checkout.mkdir()
            for name in MODULES:
                (checkout / name).write_text(f"# {name}\n", encoding="utf-8")
            script = r"""
const fs = require('fs');
const path = require('path');
const { resolveSolGuardDir } = require(process.argv[1]);
const extensionDir = process.argv[2];
const workspace = process.argv[3];
const checkout = process.argv[4];
const bundled = resolveSolGuardDir('', extensionDir, workspace);
const fromWorkspace = resolveSolGuardDir('', extensionDir, checkout);
const override = resolveSolGuardDir(checkout, extensionDir, workspace);
if (bundled !== extensionDir) throw new Error('bundle ' + bundled);
if (fromWorkspace !== checkout) throw new Error('workspace ' + fromWorkspace);
if (override !== checkout) throw new Error('override ' + override);
const missing = resolveSolGuardDir(path.join(workspace, 'missing'), extensionDir, workspace);
if (missing !== extensionDir) throw new Error('fallback ' + missing);
"""
            result = subprocess.run(
                [
                    "node",
                    "-e",
                    script,
                    str(ROOT / "vscode-extension" / "out" / "scanner.js"),
                    str(extension_dir),
                    str(empty),
                    str(checkout),
                ],
                capture_output=True,
                text=True,
                check=False,
                env=dict(os.environ),
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

            scan = subprocess.run(
                [
                    "python3",
                    "-c",
                    "import sys; sys.path.insert(0, sys.argv[1]); "
                    "import auditor, patch_suggester, rust_engine_bridge, rust_ast; "
                    "report = auditor.audit_anchor_source('pub fn x() {}', 'lib.rs'); "
                    "assert 'findings' in report; print('bundled-import-ok')",
                    str(extension_dir),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(scan.returncode, 0, scan.stdout + scan.stderr)
            self.assertIn("bundled-import-ok", scan.stdout)

    def test_package_manifest_describes_the_bundle(self) -> None:
        package = json.loads((ROOT / "vscode-extension" / "package.json").read_text(encoding="utf-8"))
        props = package["contributes"]["configuration"]["properties"]
        description = props["solguard.cliDir"]["description"]
        self.assertIn("bundled", description)
        self.assertIn("auditor.py", description)
        self.assertIn("solguard.rustBin", props)
        self.assertIn("PATH", props["solguard.rustBin"]["description"])
        self.assertIn("~/.cargo/bin", props["solguard.rustBin"]["description"])
        commands = {c["command"] for c in package["contributes"]["commands"]}
        self.assertIn("solguard.selectEngine", commands)

    def test_vsix_auto_discovers_rust_bin_without_clidir(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            staging = pathlib.Path(temp)
            with zipfile.ZipFile(VSIX) as archive:
                archive.extractall(staging)
            extension_dir = staging / "extension"
            fake_home = staging / "home"
            cargo_bin = fake_home / ".cargo" / "bin"
            cargo_bin.mkdir(parents=True)
            cargo_ast = cargo_bin / "solguard-ast"
            cargo_ast.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            cargo_ast.chmod(0o755)
            custom_ast = staging / "solguard-ast-custom"
            custom_ast.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            custom_ast.chmod(0o755)
            empty_ws = staging / "empty-ws"
            empty_ws.mkdir()

            script = r"""
const { resolveRustEngineBin } = require(process.argv[1]);
const extDir = process.argv[2];
const ws = process.argv[3];
const home = process.argv[4];
const cargoAst = process.argv[5];
const customAst = process.argv[6];
const env = { HOME: home, PATH: '' };
const fromCargo = resolveRustEngineBin('', extDir, extDir, ws, env);
if (fromCargo !== cargoAst) throw new Error('cargo ' + fromCargo);
const fromSetting = resolveRustEngineBin(customAst, extDir, extDir, ws, env);
if (fromSetting !== customAst) throw new Error('setting ' + fromSetting);
"""
            res = subprocess.run(
                [
                    "node",
                    "-e",
                    script,
                    str(extension_dir / "out" / "scanner.js"),
                    str(extension_dir),
                    str(empty_ws),
                    str(fake_home),
                    str(cargo_ast),
                    str(custom_ast),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


if __name__ == "__main__":
    unittest.main()
