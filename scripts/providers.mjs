// Local operator CLI only. Never accept a provider path or command from MCP.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID } from "node:crypto";
import { spawnSync } from "node:child_process";
import { config, executable, parseRegistry, ids } from "../src/registry.mjs";
const backups = path.join(path.dirname(config), "backups");
export function validate(before, next) {
  const old = parseRegistry(before),
    candidate = parseRegistry(next);
  const changed = [];
  for (const id of ids) {
    const tool = candidate[id];
    if (tool.enabled) executable(id, candidate);
    if (JSON.stringify(old[id]) === JSON.stringify(tool)) continue;
    if (
      tool.enabled &&
      (tool.path !== old[id].path || tool.version !== old[id].version) &&
      !tool.sha256
    )
      throw Error("Supply sha256 for changed engine " + id);
    if (tool.version !== old[id].version && tool.path === old[id].path)
      throw Error("Install versions side by side: " + id);
    changed.push(id);
  }
  return changed;
}
function atomic(dest, body) {
  const tmp = dest + "." + randomUUID() + ".tmp";
  fs.writeFileSync(tmp, body, { flag: "wx" });
  try {
    fs.renameSync(tmp, dest);
  } finally {
    fs.rmSync(tmp, { force: true });
  }
}
export function switchRegistry(dest, body, check) {
  const old = fs.readFileSync(dest);
  const folder = path.join(path.dirname(dest), "backups");
  fs.mkdirSync(folder, { recursive: true });
  const id = randomUUID();
  fs.writeFileSync(path.join(folder, id + ".json"), old, { flag: "wx" });
  atomic(dest, body);
  try {
    if (!check()) throw Error("Health check failed");
  } catch (e) {
    atomic(dest, old);
    throw Error(e.message + "; restored previous manifest");
  }
  return id;
}
function main() {
  const [action, file] = process.argv.slice(2);
  if (!file || !["plan", "apply", "rollback"].includes(action))
    throw Error("plan/apply <trusted local JSON> or rollback <backup UUID>");
  if (action === "rollback" && !/^[0-9a-f-]{36}$/.test(file))
    throw Error("Invalid backup ID");
  const candidate = fs.readFileSync(
    action === "rollback" ? path.join(backups, file + ".json") : file,
    "utf8",
  );
  const current = fs.readFileSync(config, "utf8");
  if (action === "rollback") {
    const prior = parseRegistry(candidate);
    for (const id of ids) if (prior[id].enabled) executable(id, prior);
  } else {
    const changed = validate(current, candidate);
    console.log("Changes:", changed.join(", ") || "none");
    if (!changed.length || action === "plan") return;
  }
  const id = switchRegistry(
    config,
    candidate,
    () =>
      spawnSync(
        process.execPath,
        [
          "--input-type=module",
          "-e",
          `import {doctor} from './src/health.mjs';const r=await doctor({mode:'full'});console.log(r);if(!r.ok)process.exitCode=1`,
        ],
        {
          cwd: fileURLToPath(new URL('../',import.meta.url)),
          stdio: "inherit",
          timeout: 240000,
        },
      ).status === 0,
  );
  console.log("Backup:", id, "Restart BinScan or /reload.");
}
if (
  process.argv[1] &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)
)
  main();
