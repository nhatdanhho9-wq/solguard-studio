#!/usr/bin/env python3
"""Deterministic OPC-compliant VS Code .vsix packager (zero npm/vsce network deps)."""
from __future__ import annotations

import json
import pathlib
import sys
import zipfile
from xml.sax.saxutils import escape

EXT_ROOT = pathlib.Path(__file__).resolve().parent.parent
REPO_ROOT = EXT_ROOT.parent
BUNDLED_PY = (
    "auditor.py",
    "patch_suggester.py",
    "rust_engine_bridge.py",
    "rust_ast.py",
    "rust_engine/src/init_guard.json",
)


CONTENT_TYPES_XML = """<?xml version="1.0" encoding="utf-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension=".vsixmanifest" ContentType="text/xml"/>
  <Default Extension=".json" ContentType="application/json"/>
  <Default Extension=".js" ContentType="application/javascript"/>
  <Default Extension=".map" ContentType="application/json"/>
  <Default Extension=".md" ContentType="text/markdown"/>
  <Default Extension=".txt" ContentType="text/plain"/>
  <Default Extension=".py" ContentType="text/x-python"/>
</Types>
"""


def build_manifest(pkg: dict) -> str:
    publisher = escape(pkg["publisher"])
    name = escape(pkg["name"])
    version = escape(pkg["version"])
    display_name = escape(pkg.get("displayName", name))
    description = escape(pkg.get("description", ""))
    engine = escape(pkg.get("engines", {}).get("vscode", "^1.85.0"))
    categories = escape(",".join(pkg.get("categories", ["Linters"])))
    keywords = escape(",".join(pkg.get("keywords", [])))
    repo_url = escape(pkg.get("repository", {}).get("url", ""))

    return f"""<?xml version="1.0" encoding="utf-8"?>
<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011" xmlns:d="http://schemas.microsoft.com/developer/vsx-schema-design/2011">
  <Metadata>
    <Identity Language="en-US" Id="{name}" Version="{version}" Publisher="{publisher}"/>
    <DisplayName>{display_name}</DisplayName>
    <Description xml:space="preserve">{description}</Description>
    <Tags>{keywords}</Tags>
    <Categories>{categories}</Categories>
    <GalleryFlags>Public</GalleryFlags>
    <Properties>
      <Property Id="Microsoft.VisualStudio.Code.Engine" Value="{engine}"/>
      <Property Id="Microsoft.VisualStudio.Code.ExtensionDependencies" Value=""/>
      <Property Id="Microsoft.VisualStudio.Code.ExtensionPack" Value=""/>
      <Property Id="Microsoft.VisualStudio.Code.ExtensionKind" Value="workspace"/>
      <Property Id="Microsoft.VisualStudio.Services.Links.Source" Value="{repo_url}"/>
      <Property Id="Microsoft.VisualStudio.Services.Links.GitHub" Value="{repo_url}"/>
    </Properties>
    <License>extension/LICENSE.txt</License>
  </Metadata>
  <Installation>
    <InstallationTarget Id="Microsoft.VisualStudio.Code"/>
  </Installation>
  <Dependencies/>
  <Assets>
    <Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true"/>
    <Asset Type="Microsoft.VisualStudio.Services.Content.Details" Path="extension/README.md" Addressable="true"/>
    <Asset Type="Microsoft.VisualStudio.Services.Content.Changelog" Path="extension/CHANGELOG.md" Addressable="true"/>
    <Asset Type="Microsoft.VisualStudio.Services.Content.License" Path="extension/LICENSE.txt" Addressable="true"/>
  </Assets>
</PackageManifest>
"""


def main() -> int:
    pkg_path = EXT_ROOT / "package.json"
    out_dir = EXT_ROOT / "out"
    if not (out_dir / "extension.js").is_file():
        print("Error: out/extension.js missing. Run `npm run compile` first.", file=sys.stderr)
        return 1

    pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
    vsix_name = f"{pkg['name']}-{pkg['version']}.vsix"
    vsix_path = EXT_ROOT / vsix_name

    # Fixed metadata keeps the same bytes across clean checkouts and rebuilds.
    with zipfile.ZipFile(vsix_path, "w") as zf:
        def add(name: str, content: str | bytes) -> None:
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            zf.writestr(info, content, compress_type=zipfile.ZIP_DEFLATED)

        add("[Content_Types].xml", CONTENT_TYPES_XML)
        add("extension.vsixmanifest", build_manifest(pkg))
        add("extension/package.json", pkg_path.read_bytes())
        for name in ("README.md", "CHANGELOG.md"):
            add(f"extension/{name}", (EXT_ROOT / name).read_bytes())
        add("extension/LICENSE.txt", (EXT_ROOT / "LICENSE").read_bytes())
        for f in sorted(out_dir.rglob("*")):
            if f.is_file():
                rel = f.relative_to(EXT_ROOT).as_posix()
                add(f"extension/{rel}", f.read_bytes())
        for name in BUNDLED_PY:
            add(f"extension/{name}", (REPO_ROOT / name).read_bytes())

    size_kb = vsix_path.stat().st_size / 1024.0
    print(f"Packaged VSIX: {vsix_path} ({size_kb:.1f} KiB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
