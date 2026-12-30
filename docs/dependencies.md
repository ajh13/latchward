# Locked Rust dependency review

Install [cargo-deny 0.22.3](https://github.com/EmbarkStudios/cargo-deny/releases/tag/0.22.3) with `cargo install cargo-deny --locked --version 0.22.3` or verify its release archive. Run `cargo deny --locked check` from the repository root with network access for RustSec and registry updates. CI uses the same command on PRs, main and Tuesday at 09:23 UTC. A scheduled failure needs triage even when the lockfile has not changed.

[Policy](../deny.toml) covers development dependencies too. Require crates.io for external crates, one version of each listed cryptographic component and the D13 AWS-LC TLS provider. Inspect actual edges with `cargo tree --locked --target all -i NAME`. A lock entry for an inactive optional provider alone does not enable it. Reject advisories and yanked packages. Investigate an upgrade or removal before considering a narrow, dated exception with a named reviewer.

License acceptance applies to a combined Apache-2.0 work. Six pinned dependencies of the required passkey stack retain MPL-2.0 terms on their files. Keep those files separate and preserve notices. Before distribution, make the exact covered source including modifications available and tell recipients how to obtain it. See [MPL sections 3.1–3.3](https://www.mozilla.org/en-US/MPL/2.0/#responsibilities). Recheck license terms and source availability on each upgrade. A passing scan alone cannot discharge redistribution obligations.

Weekly update groups keep major Cargo upgrades separate. Review lock changes, feature activation and new build scripts. Verify action SHAs against upstream releases. The pinned cargo-deny binary and checksum in [CI](../.github/workflows/dependencies.yml) require manual updates together.
