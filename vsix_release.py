"""Validate the exact executable payload before either server offers a download."""
from io import BytesIO
import json
from pathlib import Path
from xml.etree import ElementTree
from zipfile import BadZipFile, ZipFile
import zlib

ROOT = Path(__file__).resolve().parent
EXTENSION = ROOT / "vscode-extension"
VSIX_PATH = EXTENSION / "solguard-vscode-2.0.0.vsix"


def read_vsix(path: Path) -> bytes | None:
    """Refuse partial rollouts, including older builds with the same version."""
    try:
        data = path.read_bytes()
        with ZipFile(BytesIO(data)) as package:
            names = package.namelist()
            if len(set(names)) != len(names) or package.testzip():
                return None
            types = ElementTree.fromstring(package.read("[Content_Types].xml"))
            if types.tag != "{http://schemas.openxmlformats.org/package/2006/content-types}Types":
                return None
            for name in ("package.json", "out/extension.js", "out/scanner.js", "out/codeActions.js", "out/hover.js"):
                if package.read("extension/" + name) != (EXTENSION / name).read_bytes():
                    return None
            for name in ("auditor.py", "patch_suggester.py", "rust_engine_bridge.py", "rust_ast.py", "rust_engine/src/init_guard.json"):
                if package.read("extension/" + name) != (ROOT / name).read_bytes():
                    return None
            metadata = json.loads(package.read("extension/package.json"))
            manifest = ElementTree.fromstring(package.read("extension.vsixmanifest"))
            identity = manifest.find("./{*}Metadata/{*}Identity")
            fields = (("Id", "name"), ("Version", "version"), ("Publisher", "publisher"))
            if identity is None or any(identity.get(key) != metadata[field] for key, field in fields):
                return None
        return data
    except (OSError, LookupError, BadZipFile, zlib.error, RuntimeError, EOFError, ValueError, ElementTree.ParseError):
        return None
