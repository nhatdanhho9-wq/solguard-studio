#!/usr/bin/env python3
"""Discover hook so `verify.sh` runs tests/test_docs.py."""
from __future__ import annotations

import importlib.util
import pathlib
import unittest

_PATH = pathlib.Path(__file__).resolve().parent / "tests" / "test_docs.py"
_SPEC = importlib.util.spec_from_file_location("solguard_test_docs", _PATH)
if _SPEC is None or _SPEC.loader is None:
    raise RuntimeError(f"Cannot load {_PATH}")
_MOD = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MOD)


def load_tests(
    loader: unittest.TestLoader,
    tests: unittest.TestSuite,
    pattern: str | None,
) -> unittest.TestSuite:
    return loader.loadTestsFromModule(_MOD)
