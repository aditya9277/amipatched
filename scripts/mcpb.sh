#!/bin/sh
# Builds one MCP bundle (.mcpb) per release target, for the official MCP
# Registry. GoReleaser runs this after each build (see .goreleaser.yaml).
#
# An .mcpb is a zip with manifest.json at its root and the server inside:
#   https://github.com/modelcontextprotocol/mcpb/blob/main/MANIFEST.md
# The manifest has no CPU-architecture field, so each OS+arch gets its own
# bundle; server.json lists all of them.
#
# usage: scripts/mcpb.sh <binary path> <goos> <goarch> <version>
set -eu

bin="$1"
goos="$2"
goarch="$3"
version="$4"

case "$goos" in
  darwin) platform=darwin; exe=amipatched ;;
  linux) platform=linux; exe=amipatched ;;
  windows) platform=win32; exe=amipatched.exe ;;
  *) echo "mcpb.sh: unsupported GOOS $goos" >&2; exit 1 ;;
esac
case "$version" in
  *[!0-9A-Za-z.+-]*) echo "mcpb.sh: unexpected version $version" >&2; exit 1 ;;
esac

out_dir="dist/mcpb"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/server" "$out_dir"
cp "$bin" "$work/server/$exe"
chmod 0755 "$work/server/$exe"

# Clients append .exe on Windows, so the command has no extension.
cat > "$work/manifest.json" <<EOF
{
  "manifest_version": "0.3",
  "name": "amipatched",
  "display_name": "amipatched",
  "version": "$version",
  "description": "Checks your whole developer machine for vulnerable, end-of-life and compromised software, explains what matters in plain language, and fixes things only after you approve in amipatched's own window, with backup and undo.",
  "author": { "name": "Aditya Gupta", "url": "https://github.com/aditya9277" },
  "repository": { "type": "git", "url": "https://github.com/aditya9277/amipatched" },
  "homepage": "https://github.com/aditya9277/amipatched",
  "license": "Apache-2.0",
  "server": {
    "type": "binary",
    "entry_point": "server/$exe",
    "mcp_config": {
      "command": "\${__dirname}/server/amipatched",
      "args": ["mcp"],
      "env": {}
    }
  },
  "compatibility": { "platforms": ["$platform"] }
}
EOF

target="$(pwd)/$out_dir/amipatched_${version}_${goos}_${goarch}.mcpb"
rm -f "$target"
# -X drops extra file attributes; -q keeps CI logs short. Unix permissions
# (the executable bit) are kept.
(cd "$work" && zip -q -X -r "$target" manifest.json server)
echo "mcpb: $target"
