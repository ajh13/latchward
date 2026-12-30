#!/bin/sh
# The release floor is the compiler we run, even with a local rustup override.
set -eu
cd "$(dirname "$0")/.."
cargo metadata --locked --format-version 1 --no-deps | python3 -c '
import json, subprocess, sys
packages = json.load(sys.stdin)["packages"]
compiler = subprocess.check_output(["rustc", "--version"], text=True).split()[1]
for package in packages:
    if package["name"] != "latchward-mcp" and any(d["name"] == "rmcp" for d in package["dependencies"]):
        sys.exit(package["name"] + " imports rmcp outside the inbound adapter")
    if package["rust_version"] != compiler:
        sys.exit(package["name"] + f" must declare the tested MSRV {compiler}")
'
python3 scripts/check.py
cargo fmt --all --check
(cd ui && npm ci --ignore-scripts --no-audit --no-fund && npm run build)
cargo fetch --locked
export CARGO_NET_OFFLINE=true
cargo clippy --locked --workspace --all-targets -- -D warnings
# The default target selection includes doctests. --all-targets would omit them.
cargo test --locked --workspace
git diff --check
