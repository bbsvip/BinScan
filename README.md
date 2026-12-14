# BinScan

**Inspect software artifacts locally, keep evidence with each project, and reuse results through MCP.**

[Tiếng Việt](docs/vi.md) · [Provider setup](docs/providers.md) · [References](docs/references.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

**1.0.0 — stable core.** BinScan is a stdio MCP server, not a GUI or a scanner that delivers a security verdict. It reads staged binaries, never patches them, and never launches them as programs. It does write derived files, indexes and reports. Use only on artifacts you are authorized to inspect.

### 1.0 support boundary

The stable core covers the stdio protocol, local read-only inspection, project storage, evidence, pattern/workflow memory and job lifecycle. Optional third-party adapters are version-dependent. Physical-device diagnostics are experimental, opt-in and excluded from the stable guarantee. No device is required. Saved results without a matching integrity record or digest are ignored; repeat the original analysis to rebuild them. An interrupted job is not replayed automatically. When upgrading from an RC, stop the server, back up `.binscan` and `BINSCAN_HOME`, install the new source and reuse your existing home. `init` preserves its configuration. Do not use the same workspace simultaneously with multiple server versions.

## Run locally

1. Install [Node.js](https://nodejs.org/) with npm (24.14+; tested locally on Node 26.13 on Windows). Extract the source release or clone this repository. Open a terminal in the directory containing `package-lock.json`.
2. Optional: choose an **absolute** data location before setup. The default is `~/.binscan-data`. PowerShell: `$env:BINSCAN_HOME='D:\BinScanData'`. POSIX: `export BINSCAN_HOME="$HOME/.local/share/binscan"`. Keep this separate from source and samples.
3. Run:

```sh
npm ci --ignore-scripts
npm run setup
npm run doctor -- full
npm test
```

`setup` creates a local configuration only if missing and prints ready-to-merge JSON with absolute paths. `doctor full` runs synthetic core fixtures, not a live test of every provider. A disabled provider is expected on first install. **No Java, Python, API key, GPU or external provider is needed for the core.** Use the lockfile; this repository is not published on npm.

## Connect an MCP client

Merge the `binscan` entry from setup into your client's stdio server map, preserving existing entries. Example only; prefer the generated paths:

```json
{
  "mcpServers": {
    "binscan": {
      "command": "/usr/bin/node",
      "args": ["/opt/BinScan/scripts/binscan.mjs", "serve"],
      "env": {"BINSCAN_HOME": "/home/example/.binscan-data"}
    }
  }
}
```

For Pi with an MCP extension using `mcpServers`, merge into its `mcp.json`, reload the extension or restart Pi, then check `pi mcp list`. Clients may use different config keys. Use `node scripts/binscan.mjs serve` directly for stdio; it waits for MCP messages. Do not use a shell banner or an npm wrapper that prints to stdout. The CLI also supports `--version`, `init` and `doctor quick|standard|full`.

## First 3 minutes

Create a new empty directory outside the installation. In your client call these tools (notation below shows tool names and JSON arguments, not shell commands):

```text
project({"root":"/absolute/path/to/demo"})
```

Copy a harmless JS file named `demo.js` into the returned `inputs` directory (`.binscan/inputs`). For example: `export const add = (x, y) => x + y;`. Then call:

```text
workflow({"name":"demo.js","output_mode":"summary","max_chars":2000})
web({"name":"demo.js"})
binary_view({"name":"demo.js","offset":0,"length":16})
pattern({"name":"demo.js"})
report({})
```

Repeat `web` to check `reused:true`. For a saved `ref`, page with `result({"ref":"analysis/<uuid>.json","limit":8000})` until `nextOffset` is null. Refresh deliberately with `refresh:true`. A different view alone should not re-run the engine.

## Tool map (27)

| Purpose | Tools |
|---|---|
| Workspace and checks | `project`, `providers`, `doctor`, `catalog`, `jobs` |
| Read-only inspection | `triage`, `binary_view`, `inventory`, `web`, `package_info` |
| Optional engines | `analyze`, `android`, `dotnet`, `crosscheck`, `search_strings`, `device` |
| Evidence and comparison | `result`, `search`, `evidence`, `compare`, `compare_index`, `graph`, `report` |
| Guidance and recognition | `knowledge`, `workflow`, `pattern`, `pattern_stats` |

`binary_view` reads 1–2048 bytes from a zero-based offset. `inventory` reads archive metadata lazily and reuses a project-local SHA-256 directory index across pages; pre/post input integrity checks remain. Archive inventory is limited to 512 MiB and 100,000 entries. Duplicate names collapse in a comparison; ambiguous APK members are rejected. ZIP/XAPK/APKS members are inspected separately, never merged. `package_info` recognizes selected ASAR, PyInstaller and Nuitka metadata; it does not recover original source. `catalog` starts the selected provider. `compare_index` compares two previously saved DEX search refs, not executables or behavior.

Start with `summary` or `overview`, then `focused` with `focus`, `outline`, `reference` or `full` as needed. `diff` is for comparisons. `interface` is a heuristic view of JADX class source. Static matches, workflow votes and similar AST shapes are leads, not proof of behavior. No embedded LLM service is required; your MCP client may transmit outputs to its model.

## Storage and limitations

- `.binscan/` contains staged copies, SQLite history, scripts, evidence, saved results, reports and pattern/workflow snapshots. **Never publish this directory.** Existing Prism workspaces are not automatically imported or changed.
- `BINSCAN_HOME/config/tools.json` controls trusted local providers. `cache/projects/<id>` contains derived data including reversible DEX strings. `knowledge/` holds cross-project fingerprints and pseudonymous votes. For strict isolation, set a separate home per client session. Neither a project deletion nor an uninstall clears shared records.
- One active project and APK per process. Background searches use separate DEX and JADX lanes. `jobs({})` lists jobs; `jobs({"job_id":"<uuid>"})` polls. `submitted:false` means retry later. Unknown progress is null. `jobs({"action":"cancel","job_id":"<uuid>"})` may close the live provider. Finished refs persist; session handles do not.
- `npm run benchmark` compares two SHA-256 read buffer sizes on a synthetic 256 MiB file. This is not an end-to-end performance test. See [contributing](CONTRIBUTING.md) for the optional provider suite.
- Core CI is configured for Windows and Linux. Optional tools vary by OS. Ghidra cross-check is Windows-only. No claim of universal format coverage or full call graphs. See [configuration](docs/providers.md) before enabling third-party tools.

License: [ISC](LICENSE) for original BinScan code. External tools are not bundled.