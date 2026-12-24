#!/usr/bin/env bash
# Rewrite the API reference from the code:
#
#   config/api.json                 every route, from the #[route(...)] attributes
#   config/mcp.json                 every MCP tool, from the mcp = in those attributes
#   config/api.md                   every route, as tables to read
#   config/mcp.md                   every MCP tool, as tables to read
#
# Run it after adding or changing a route or a tool, and commit the files with
# the change. `cargo test` fails while any of them is out of date. The files are
# written by the ignored test write_the_reference_files, which this runs.
#
#   scripts/api_docs.sh
set -euo pipefail
cd "$( dirname "${BASH_SOURCE[0]}" )/.."
cargo test --quiet -- --ignored write_the_reference_files
echo "wrote config/api.json, config/mcp.json, config/api.md and config/mcp.md"
