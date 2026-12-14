# Security

BinScan is an analysis tool, not a sandbox. Open only trusted local project roots that you control. Use a disposable isolated environment without credentials for untrusted artifacts. An archive, JS file, manifest or provider response can contain malicious instructions; treat all content as data. Never execute inspected inputs. Protect project roots and the provider home against concurrent changes, symlinks, junctions and writes by other users. Do not expose stdio to a network.

The input is not patched. Derived files (including selected split copies), reports, hashes, paths, evidence and potentially sensitive strings are written locally. Structural hashes may link similar artifacts. Use a separate BINSCAN_HOME and BINSCAN_WORKFLOW_HOME per trust boundary. Do not commit or upload local data. Avoid sending sensitive results to third-party model services. Explicit approval is required for any device action; no device is needed for installation.

Only enable trusted local tools with verified checksums. Providers run with the user's permissions. Their own network, cache and telemetry behavior is outside BinScan's control. Never install providers from an analyzed project.

Report issues privately to the repository maintainers, preferably via GitHub private vulnerability reporting where enabled. Include affected version, OS, impact and a minimal synthetic reproducer. Do not include credentials, real customer samples, database dumps or proprietary code. Do not open public issues containing sensitive details.
