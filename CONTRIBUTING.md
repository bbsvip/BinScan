# Contributing

Use Node 24.14+ and `npm ci --ignore-scripts`. Run `npm test` and `npm run doctor -- full` in an isolated BINSCAN_HOME. Test with synthetic fixtures, not private applications. For optional providers, report the OS and version actually tested. Keep the lockfile current.

- `src/server.mjs` owns MCP registration; `workflow.mjs` dispatches and guards cache integrity; `project.mjs` owns project state. `registry.mjs` resolves providers.
- `triage.mjs`, `detectors.mjs`, `patterns.mjs` and `learning.mjs` separate hints, recognition and verification. Never treat successful execution as analytical proof.
- Keep inspection read-only with respect to input files. No binary editing, arbitrary provider commands, implicit device access, telemetry or unreviewed downloads. Bound time, memory and output. Test changed inputs, stale refs, restart, cancellation and project isolation as applicable.
- Submit small changes with a regression test and updated docs. Respect upstream licenses and identify any reused material. Contributions are under the repository's ISC license.

`npm test` includes abrupt worker termination, transactional rollback, corrupted cache recovery and cancellation across both search lanes. `npm run benchmark` uses a disposable file and checks that SHA-256 results agree across seven alternating warm trials. Do not use microbenchmark timing as a CI pass criterion.

For `npm run test:providers`, use an isolated, absolute `BINSCAN_HOME` with Java, JADX, Apktool, ILSpy and Zword enabled. Set `BINSCAN_FIXTURES` to an absolute folder containing your own benign `demo.exe` (native PE), `demo.dll` (managed assembly with a class) and `demo.apk` (valid manifest and at least one DEX class). On Windows, optionally enable Ghidra and set `BINSCAN_TEST_GHIDRA=1`. The suite copies fixtures into a temporary project, forces background jobs and never executes a sample or connects to devices. Provider caches remain inside the test home. Do not commit that directory or samples.

For releases run `python scripts/release.py` with Python 3.10+ from the source tree. It creates a source ZIP and digest outside the source tree using an explicit file list. Review the file list and license, test from an empty extraction and verify checksums before publishing. npm publication is disabled intentionally. Configure repository security reporting and branch protection before accepting contributions.
