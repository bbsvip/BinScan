import fs from "node:fs";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { base, root } from "./cache.mjs";
import { project, db } from "./project.mjs";
import { inventory, executable } from "./registry.mjs";
const exec = promisify(execFile);
export async function doctor({ mode }) {
  const checks = {},
    all = inventory();
  const tmp = path.join(base, "cache", "binscan", "doctor");
  fs.mkdirSync(tmp, { recursive: true });
  const env = {
    ...process.env,
    TEMP: tmp,
    TMP: tmp,
    TMPDIR: tmp,
    DOTNET_CLI_HOME: tmp,
    DOTNET_CLI_TELEMETRY_OPTOUT: "1",
    PYTHONDONTWRITEBYTECODE: "1",
  };
  const opts = {
    cwd: root,
    env,
    windowsHide: true,
    timeout: 12000,
    maxBuffer: 1048576,
  };
  for (const [id, info] of Object.entries(all))
    checks[id] = !info.enabled
      ? "disabled"
      : info.available
        ? "present"
        : info.issue;
  if (project)
    checks.database = db.prepare("PRAGMA quick_check(1)").get().quick_check;
  let ok =
    Object.values(all).every((t) => !t.enabled || t.available) &&
    (!project || checks.database === "ok");
  if (mode !== "quick" && all.ghidra.available) {
    const properties = path.resolve(
      path.dirname(executable("ghidra")),
      "../Ghidra/application.properties",
    );
    const version = fs.existsSync(properties)
      ? fs
          .readFileSync(properties, "utf8")
          .match(/^application\.version=(.+)$/m)?.[1]
          ?.trim()
      : null;
    checks.ghidra = version ?? "unknown";
    if (version !== all.ghidra.configuredVersion) ok = false;
  }
  if (mode !== "quick") {
    const probes = {
      java: ["java", "-version"],
      zword: ["zword", "--version"],
      apktool: [
        "java",
        "-Djava.io.tmpdir=" + tmp,
        "-Duser.home=" + tmp,
        "-jar",
        null,
        "--version",
      ],
      ilspy: ["ilspy", "--disable-updatecheck", "--version"],
      adb: ["adb", "version"],
      frida: ["frida", "-I", "-c", "import frida;print(frida.__version__)"],
    };
    for (const [id, [bin, ...args]] of Object.entries(probes)) {
      if (!all[id].available) continue;
      try {
        const r = await exec(
          executable(bin),
          args.map((x) => x ?? executable("apktool")),
          opts,
        );
        const s = (r.stdout + " " + r.stderr).trim();
        checks[id] = s.split(/\r?\n/)[0].slice(0, 100);
        if (!s.includes(all[id].configuredVersion)) {
          ok = false;
          checks[id] += " (version mismatch)";
        }
      } catch (e) {
        checks[id] = "probe failed: " + (e.code ?? "error");
        ok = false;
      }
    }
  }
  if (mode === "full") {
    const sandbox = fs.realpathSync(fs.mkdtempSync(path.join(tmp, "fixture-")));
    try {
      const run = await exec(process.execPath, ["tests/core.mjs"], {
        ...opts,
        timeout: 150000,
        env: { ...env, BINSCAN_TEST_ROOT: sandbox, CHECK_GHIDRA: "" },
      });
      checks.fixtures = run.stdout.includes("PASS core")
        ? "passed"
        : "incomplete";
      if (checks.fixtures !== "passed") ok = false;
    } catch (e) {
      ok = false;
      checks.fixtures =
        "failed: " + (e.code ?? "error") + "; run npm test for details";
    } finally {
      fs.rmSync(sandbox, { recursive: true, force: true, maxRetries: 3 });
    }
  }
  return {
    mode,
    ok,
    checks,
    node: process.version,
    device: "not queried",
    scope:
      "Full runs provider-free core fixtures; Ghidra and device sessions excluded.",
  };
}
