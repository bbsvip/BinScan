import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";
import { z } from "zod";
import { base, root } from "./cache.mjs";
export const config = path.join(base, "config", "tools.json");
export const example = fileURLToPath(
  new URL("../config/tools.example.json", import.meta.url),
);
export const ids = [
  "zword",
  "jadx",
  "apktool",
  "java",
  "ghidra",
  "ilspy",
  "adb",
  "frida",
];
const entry = z
  .object({
    path: z.string().min(1),
    version: z.string().min(1),
    role: z.string(),
    enabled: z.boolean(),
    requires: z.array(z.enum(ids)).default([]),
    sha256: z
      .string()
      .regex(/^[a-f0-9]{64}$/)
      .optional(),
  })
  .strict();
export function parseRegistry(text) {
  const map = z
    .object(Object.fromEntries(ids.map((id) => [id, entry])))
    .strict()
    .parse(JSON.parse(text));
  function visit(id, seen) {
    if (seen.has(id)) throw Error("Circular dependency " + id);
    for (const dep of map[id].requires) visit(dep, new Set([...seen, id]));
  }
  for (const id of ids) {
    visit(id, new Set());
    const p = map[id].path;
    if (/^(?:[\\/]{2}|[a-z]+:\/\/)/i.test(p) || p.split(/[\\/]/).includes(".."))
      throw Error("Invalid local provider path");
  }
  return map;
}
export const registry = parseRegistry(
  fs.readFileSync(fs.existsSync(config) ? config : example, "utf8"),
);
export const location = (id, map = registry) =>
  path.resolve(base, map[id].path);
export function sha(p) {
  const fd = fs.openSync(p, "r"),
    h = createHash("sha256"),
    b = Buffer.alloc(1024 * 1024);
  try {
    let n;
    while ((n = fs.readSync(fd, b, 0, b.length, null)))
      h.update(b.subarray(0, n));
    return h.digest("hex");
  } finally {
    fs.closeSync(fd);
  }
}
const verified = new Map();
export function executable(id, map = registry) {
  const r = map[id];
  if (!r.enabled) throw Error(id + " is disabled");
  for (const dep of r.requires) executable(dep, map);
  const p = location(id, map),
    s = fs.statSync(p, { throwIfNoEntry: false });
  if (!s?.isFile()) throw Error(id + " not installed");
  if (r.sha256) {
    const key = [p, s.size, s.ctimeMs, s.mtimeMs].join(":");
    if (!verified.has(key)) verified.set(key, sha(p));
    if (verified.get(key) !== r.sha256) throw Error(id + " checksum mismatch");
  }
  return p;
}
export function inventory() {
  return Object.fromEntries(
    ids.map((id) => {
      const { enabled, role, version, requires, sha256 } = registry[id];
      let issue;
      try {
        executable(id);
      } catch (e) {
        issue = e.message;
      }
      return [
        id,
        {
          enabled,
          role,
          configuredVersion: version,
          requires,
          available: !issue,
          issue,
          pinned: !!sha256,
        },
      ];
    }),
  );
}
export function fingerprint(tool) {
  const id =
    { android: "apktool", crosscheck: "ghidra", dotnet: "ilspy" }[tool] ?? tool;
  if (!ids.includes(id))
    return ["web", "triage", "package_info"].includes(tool)
      ? "rc1-" + tool
      : "0.7.0";
  const r = registry[id],
    p = location(id),
    s = fs.statSync(p, { throwIfNoEntry: false });
  return [
    id,
    r.version,
    p,
    s?.size,
    s?.mtimeMs,
    r.sha256,
    ...r.requires.map(fingerprint),
    ...(tool === "crosscheck"
      ? [
          fingerprint("zword"),
          fs.statSync(path.join(root, "scripts/BinScanFacts.java")).mtimeMs,
        ]
      : []),
  ];
}
