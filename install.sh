#!/usr/bin/env bash
# supertool installer (macOS / Linux)
#
#   bash install.sh
#
# Fetches the third-party components that may not be bundled, verifies them
# against the sha256 in third_party/manifest.json, and prints the three ways
# to wire the kit into an agent.  The analysers themselves are plain python
# and run anywhere python 3.9+ runs; the Windows-only paths are the guard
# exports, the memory dumper and the .NET startup hook.

set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="${PYTHON:-python3}"

echo "python: $($PY --version 2>&1)"

echo
echo "==> fetching the third-party components (verified against the manifest)"
"$PY" "$ROOT/tools/fetch_third_party.py" --download || \
    echo "some components could not be fetched - the kit still runs without them"

echo
echo "==> doctor"
"$PY" "$ROOT/tools/doctor.py"

echo
echo "Wiring it into an agent:"
echo
echo "  skill  (works with every agent that speaks the skill format)"
echo "         copy  '$ROOT/skill/supertool'  into the agent's skills folder"
echo "         .claude/skills  .cursor/skills  .github/skills  ~/.codex/skills"
echo
echo "  mcp    (every agent that speaks MCP)"
echo "         { \"mcpServers\": { \"supertool\": {"
echo "           \"command\": \"$PY\","
echo "           \"args\": [\"$ROOT/mcp_server/server.py\"] } } }"
echo
echo "  cli    (any agent with a shell - nothing to install)"
echo "         $PY \"$ROOT/_hexp_inspect/tools/hex_route.py\" <file> --dry --json"
echo
echo "Full instructions: skill/supertool/references/install.md"
