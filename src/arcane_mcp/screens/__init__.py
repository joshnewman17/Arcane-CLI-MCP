"""Interactive screens: read-only payloads for the MCP Apps views (see ``arcane_mcp.ui``).

Each module has ``collect(...)`` (a JSON payload) and ``render_text(payload)`` (the plain-text answer
for clients that don't render MCP Apps, and for the model). Screens only read, through
``CliRunner.run`` (so redaction, audit and output caps apply), and may only suggest changes as
display-only hand-offs (see ``_common.handoff``).
"""
