# Exercise the inbound trust boundary

Install `rustup toolchain install nightly-2026-12-15 --profile minimal` and `cargo install cargo-fuzz --locked --version 0.13.2`. Use a supported [cargo-fuzz](https://rust-fuzz.github.io/book/cargo-fuzz/tutorial.html) platform with a C++ compiler. Run from a clean lockfile at the repository root.

- `sh scripts/fuzz.sh` runs the CI smoke test with AddressSanitizer for 20 seconds after compilation.
- `sh scripts/fuzz.sh 1800` runs a longer local campaign with the accumulated corpus.
- Replay a failure with `cargo +nightly-2026-12-15 fuzz run --dev ingress PATH_TO_ARTIFACT`. Reduce it with `cargo +nightly-2026-12-15 fuzz tmin --dev ingress PATH_TO_ARTIFACT`. Turn the smallest safe case into a named regression test.

The [target](fuzz_targets/ingress.rs) checks the raw MCP guard and the only deserializable input to intent construction. An accepted frame must remain valid when re-encoded within the byte limit. A typed request must round trip canonically and cannot also be an MCP frame. Inputs cross the 8192-byte limit. The [deterministic suite](../docs/v0.1-gates.md#bounded-fuzz-run) separately exercises opaque handles. Keep generated corpus files and failures out of Git. Use synthetic seeds only.
