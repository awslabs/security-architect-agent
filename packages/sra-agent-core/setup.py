# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""
sra-agent-core packaging setup.

Metadata lives in pyproject.toml; this file declares data files and, for the
internal build only, the step that writes build/publish-src/sra-agent-core.tar.
"""

import os
import runpy

from setuptools import setup

# Declare your non-python data files:
# Files underneath configuration/ will be copied into the build preserving the
# subdirectory structure if they exist.
data_files = []
for root, dirs, files in os.walk("configuration"):
    data_files.append(
        (os.path.relpath(root, "configuration"), [os.path.join(root, f) for f in files])
    )

# bin/publish_src.py is not published, so a public checkout builds with no extra options.
_PUBLISH_SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bin", "publish_src.py")
_options = runpy.run_path(_PUBLISH_SRC)["setup_options"]() if os.path.isfile(_PUBLISH_SRC) else {}

setup(
    # include data files
    data_files=data_files,
    **_options,
)
