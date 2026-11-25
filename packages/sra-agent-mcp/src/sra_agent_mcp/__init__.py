# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""MCP server host for Security Architect Agent for AWS.

Exposes the sra-agent-core tool library over the Model Context Protocol. The server is in
``server.py``, the environment it resolves at startup in ``config.py``.

Deliberately empty of re-exports: importing this package must not pull in the MCP SDK for a
caller that only wanted ``ServerConfig``.
"""
