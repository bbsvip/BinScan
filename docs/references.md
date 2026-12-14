# Design references and upstream projects

BinScan is the analysis-only distribution derived from the local Prism project. This list records ideas and dependencies, not endorsements, code equivalence or affiliation.

| Reference | Relationship |
|---|---|
| [Seep Reverse Lab](https://github.com/angusdevgo/Seep-Reverse-Lab) | Inspiration for integrating tool selection, operational knowledge and evidence delivery. BinScan uses advisory routes and preserves input files. No Seep code, prompts, database or engines are shipped. |
| [LeanREA](https://github.com/aicodeking/leanrea) | Reference for lightweight, focused analysis rather than loading an entire artifact into model context. |
| [Detect It Easy](https://github.com/horsicq/Detect-It-Easy) | Inspiration for early format identification. BinScan has independent heuristics, not the DiE signature database. |
| [Zword](https://github.com/sai2fast/zword) | Optional native MCP integration. [Ghidra](https://github.com/NationalSecurityAgency/ghidra) is a separate, optional structural cross-check. |
| [JADX](https://github.com/skylot/jadx), [headless MCP](https://github.com/1013503897/jadx-headless-mcp), [smali](https://github.com/google/smali) | Optional Android providers and the data structures consumed by the Java DEX reader. |
| [MCP TypeScript SDK](https://github.com/modelcontextprotocol/typescript-sdk), [Babel](https://github.com/babel/babel), [Electron ASAR](https://github.com/electron/asar), [yauzl](https://github.com/thejoshwolfe/yauzl) | Runtime libraries, installed by npm. See the lockfile for exact dependency versions. |

Other external tools and download links are listed in [providers.md](providers.md). Original code uses ISC. Third-party packages retain their respective licenses. This repository does not distribute downloaded providers, test APKs, user samples or proprietary signature sets.