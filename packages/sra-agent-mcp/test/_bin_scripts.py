# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Load a script from bin/ as a module, for the tests that call its functions directly.

bin/ is not an importable package and does not ship in the wheel, so the scripts in it are loaded
from the source tree beside this file, which is where the test suite runs from.
"""

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

BIN = Path(__file__).resolve().parents[1] / "bin"


def load(name: str) -> ModuleType:
    """The module defined by ``bin/<name>.py``, loaded once per test session."""
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, BIN / f"{name}.py")
    assert spec is not None and spec.loader is not None, f"bin/{name}.py cannot be loaded"
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module
