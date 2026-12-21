# FEEDBACK: binaric compiler and skill friction (binaric-acme build)

Things hit while building binaric-acme, recorded separately from the library.

1. **`store run` takes bool args as text.** `binaric store run <name> -- true` works, but passing a Python `True` through
   subprocess fails with a `TypeError`. The skill says `bool` (`true`/`false`) is parsed, which is correct. Worth a line
   in the skill that bool operands are passed as the literal strings `true` and `false`.
2. **`store run` output vs. `run` output.** `store run` prints JSON with `results` as Rust-`Debug` strings
   (`Str("...")`, `Bytes([..])`). `binaric run` writes `results=[...]` to stderr in the same Debug form, with
   commas inside strings. Parsing needs a token regex, not a split on `, `. A machine-readable `--json` flag on
   `binaric run` would remove the parser.
3. **`store run` cannot supply keystore caps.** `--key-slot` only works on `binaric run`. Keyed roots therefore need
   a `.sexpr` wrapper run with `binaric run`, not a store name. Writing that wrapper is fine, but the skill should say
   so next to the `store run` caveat.
4. **Default fuel.** `binaric run` and `store run` default to 10,000 steps. The `acme_new_order_payload` theta
   and the CSR builder go past that on a two-name order. The harness uses `--fuel unlimited`. Consider a larger
   default for `project test`, or a note in the skill.
5. **`project test` covers pure roots with `expect_*` only.** Crypto roots (`acme_jws_sign_es384`) are exercised
   through the `test/test_sign_roundtrip.sexpr` wrapper plus Python, not the manifest. The manifest has no way to
   express "run this wrapper with a generated key and check the signature".
6. **Single-output roots return a bare value.** `store run` results for a one-output root have one element, not a
   pair. I wrote `_, x = store_run(...)` for `acme_jws_protected_jwk` and it failed. Easy to trip on; a note in the
   skill would help.
7. **Match-arm payloads.** `key_open_*` and `keygen_*` return `(sum ((cap key) bytes) (i64))`. The arm binds both
   fields, `(arm 0 (%k %pk) ...)`, and the success arm must consume the cap through `key_release_*/2`. This is the
   same shape as `destroy_key_total.sexpr` and worked first time.
8. **`if`/`select` on `str` values.** `select` works for `str` arms. `(select %c (const str "") %x)` is fine. I did
   not find an issue here, but `if` needed `(results ...)` in both regions, and missing either one was caught at check
   time with a clear message.
9. **Silent in-range assumptions.** `bytes_slice` requires `start + count <= len`. I did not confirm whether an
   out-of-range call traps or returns `(false, empty)`. I guarded every call site with `if` (the P-384 coordinate
   slices) or proved bounds (the CSV segment slice, where `i <= n` always holds). The skill should state the
   out-of-range behaviour of `bytes_slice`.
10. **Re-import after edit.** `project import-dir lib` after editing a file reported `imported: 32` and no error.
    I did not verify that callers of the edited function were rebound. The oracle re-imports into a fresh temp
    store, so it is not affected. `store propagate` would be the way to confirm; I did not run it.
11. **Own bug, caught by the oracle.** `acme_jws_protected_kid` dropped a closing `\"` after the kid value. `check`
    and `project test` passed, because they only check that the graph compiles and that the pure cases return the
    expected booleans. The byte-level cross-check against Python `json`/`cryptography` caught it. Lesson: compile
    checks do not check output strings; cross-check every builder against an independent reference.
12. **Pebble and production not exercised.** The skill has no ACME or Pebble guidance, and I did not contact
    Let's Encrypt. The mock CA covers protocol logic. A Pebble run needs `--allow-net` / TLS grants via `.bnr`
    bundles, which I did not set up.
