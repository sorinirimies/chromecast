# Frame and response property lanes

These are developer tests, not a proof of protocol correctness or a substitute for hardware interoperability and security review. They use the selected local Blood compiler; record `blood --version` and target, and check its `blood test --help`. The project remains unpinned and these scripts do not install a toolchain. Nushell is required only for this developer automation, not for library consumers.

From the repository root:

```text
nu scripts/tests/test_properties.nu   # verify developer lane arguments
nu scripts/properties.nu seed         # 128 deterministic seeds on native and VM
nu scripts/properties.nu fuzz         # 1000 VM tape candidates per tape test
```

Each lane disables the verdict cache and prints the executed command and compiler version. The seeded lane includes the tape tests; the fuzz lane deliberately skips the seed-only tests. Inspect picked, executed, skipped, refused and candidate counts, not just the final word `ok`.

Properties in `src/property_tests.blood` cover frame length and caller-bound invariants, arbitrary bounded bytes to the protobuf decoder, valid response fixtures and their prefixes, bounded arbitrary JSON-alphabet ASCII, and heartbeat routing including invalid source, destination and namespace. This bounded sample is not exhaustive: it does not cover every JSON string or protobuf encoding, TLS, a real receiver, concurrency, or resource usage under large inputs. The fixed `protoc` vectors in `wire_tests.blood` give independent examples in addition to generated round trips.

## Reduce and replay a failure

Blood prints the original and **reduced** `bt1_...` tape token when a tape assertion fails. Preserve the full reduced token, exact compiler version, platform, test name, seed and input alongside the report. With the same toolchain and source tree:

```text
nu scripts/properties.nu replay 'bt1_...'
blood test --trace --replay 'bt1_...' --engine vm
```

Replay is a separate run: do not add a target, seed sweep, fuzz mode, or test filter to `--replay`. A replay is expected to fail again until the bug is fixed; a successful replay is not evidence that the original failure was exercised unless the runner reports the intended test. After diagnosis add the minimized input as a deterministic regression test, because tape tokens may be compiler-version-sensitive. The replay lane propagates Blood's nonzero exit status.

The `--fuzz` lane is VM tape search, not coverage of native host networking or a formal proof. Run the normal project check, lint, native and release lanes separately; run native sanitizer/guard lanes where supported and report refusals or skips. Do not silently use `--update` to rewrite expectations.
