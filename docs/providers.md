# Provider configuration

Run `npm run setup` before editing. The installed config is `<BINSCAN_HOME>/config/tools.json`; [the template](../config/tools.example.json) is also the all-disabled fallback. Keep all eight entries and their dependency lists. Set only the entries you need to `enabled:true`. Paths are absolute local paths or relative to `BINSCAN_HOME`, not the checkout. Do not use URLs, network shares, parent traversal, shell commands, or environment placeholders in JSON. Use `/` or escaped `\\` on Windows.

| Identifier | Reference version | Obtain separately | Used for |
|---|---|---|---|
| `zword` | 0.2.2 | [Zword](https://github.com/sai2fast/zword/releases) `zword-mcp` | primary native provider |
| `java` | 22 | [OpenJDK](https://jdk.java.net/archive/) `bin/java` | Java tools; use a full JDK for source-file mode |
| `jadx` | 0.7.1 | [jadx-headless-mcp](https://github.com/1013503897/jadx-headless-mcp/releases) `-all.jar`, not the GUI | Android bytecode; needs Java |
| `apktool` | 3.0.3 | [Apktool](https://apktool.org/) jar | manifest/resources; needs Java |
| `ghidra` | 12.1.4 | [Ghidra](https://github.com/NationalSecurityAgency/ghidra/releases) `support/analyzeHeadless.bat` | optional Windows metadata cross-check with Zword; Java required; simple paths without spaces |
| `ilspy` | 8.2.0 | [ILSpy](https://github.com/icsharpcode/ILSpy) `ilspycmd` | .NET type inspection |
| `adb` | 35.0.2 | [Android platform-tools](https://developer.android.com/tools/releases/platform-tools) | explicitly approved Android test-device diagnostics |
| `frida` | 17.31.1 | [Frida](https://frida.re/docs/installation/) Python binding | explicitly approved device diagnostics; path is the venv Python interpreter |

These versions describe an integration baseline, not a recommendation to deploy unsupported runtimes. Use supported releases in isolated environments and verify compatibility. No provider is part of this distribution. Review each provider's license before distribution. For the optional Python binding only: create a dedicated environment with `python -m venv venv`, then `venv/Scripts/python.exe -m pip install -r requirements.txt` on Windows or `venv/bin/python -m pip install -r requirements.txt` on Linux. No global installs.

## Example: enable one provider

Stop the server. Verify the downloaded artifact against an independently trusted release checksum. For the Zword entry, replace only that object, preserving all other entries:

```json
{
  "path": "providers/zword/zword-mcp.exe",
  "version": "0.2.2",
  "role": "native-primary",
  "enabled": true
}
```

Use an actual platform-specific executable path. Pin with an additional `sha256` property containing 64 lowercase hexadecimal characters. Compare `Get-FileHash -Algorithm SHA256 <file>` or `sha256sum <file>` against the publisher's digest before trusting it. This pins the configured file only, not a full installation. For Android, enable `java` plus `jadx` or `apktool`. The DEX reader uses the compatible dexlib2 classes in the fat JAR; changing its version requires retesting. `catalog({"engine":"jadx"})` lists actual argument names after startup. No device is contacted by `doctor`.

- `npm run doctor`: availability and configured digest checks. `npm run doctor -- standard`: version probes for supported enabled tools. `npm run doctor -- full`: also tests the provider-free core, not all engine operations. A present JAR does not guarantee a working provider.
- For upgrades, stage a trusted complete config outside the repository. `npm run providers -- plan <file>` validates; `npm run providers -- apply <file>` backs up and verifies, rolling back on a failed check. Use `npm run providers -- rollback <uuid>` to restore a backup. Changed enabled paths/versions require pins. Install new versions side by side. Restart after changes. No management commands are exposed to the agent.
- `BINSCAN_JADX_JOB_THRESHOLD` defaults to 2000 classes. `BINSCAN_WORKFLOW_HOME` redirects shared workflow/pattern databases; use a private absolute path. Environment values are passed by the launching client, not auto-loaded from `.env`.
- If a provider is missing, disable its entry and dependent entries or correct their paths. A malformed config is rejected at launch; compare it with the template. If `npm ci` fails, confirm Node and npm versions, lockfile integrity and access to the npm registry. Don't install untrusted binaries from a sample directory.