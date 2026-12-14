import { createHash } from "node:crypto";
import { spawn } from "node:child_process";
import { pipeline } from "node:stream/promises";
import { createInterface } from "node:readline";
import { once } from "node:events";
import { fileURLToPath } from "node:url";
import path from "node:path";
import fs from "node:fs";
import { randomUUID } from "node:crypto";
import { RE2 } from "re2-wasm";
import { dir, javaArgs, cacheEnv } from "./cache.mjs";
import { executable } from "./registry.mjs";
const helper = fileURLToPath(
  new URL("../scripts/BinScanStrings.java", import.meta.url),
);
async function build(file, dest, signal) {
  const tmp = dest + "." + randomUUID() + ".tmp";
  const child = spawn(
    executable("java"),
    [...javaArgs("jadx"), "-Xmx768m", "-cp", executable("jadx"), helper, file],
    {
      env: { ...process.env, ...cacheEnv("jadx") },
      windowsHide: true,
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 300000,
    },
  );
  const stop = () => child.kill();
  signal?.addEventListener("abort", stop, { once: true });
  try {
    const [[code]] = await Promise.all([
      once(child, "close"),
      pipeline(child.stdout, fs.createWriteStream(tmp, { flags: "wx" })),
    ]);
    signal?.throwIfAborted();
    if (code !== 0)
      throw Error(
        "DEX index failed (unsupported input, JDK, timeout or size limit)",
      );
    fs.renameSync(tmp, dest);
  } finally {
    signal?.removeEventListener("abort", stop);
    if (child.exitCode === null) child.kill();
    fs.rmSync(tmp, { force: true });
  }
}
const decode = (s) => Buffer.from(s, "base64").toString("utf8");
export function matcher(a) {
  if (!a.regex)
    return a.match === "exact"
      ? (s) => s === a.query
      : (s) => s.includes(a.query);
  const re = new RE2(a.query, "u");
  return (s) => re.test(s);
}
export async function dexStrings(
  file,
  scope,
  a,
  test,
  signal,
  progress = () => {},
) {
  const dest = path.join(dir("jadx", "strings"), scope + ".idx");
  if (a.refresh || !fs.existsSync(dest)) {
    progress({ phase: "building" });
    await build(file, dest, signal);
  }
  signal?.throwIfAborted();
  const strings = createHash("sha256"),
    annotations = createHash("sha256");
  const size = fs.statSync(dest).size,
    buf = Buffer.alloc(Math.min(128, size)),
    fd = fs.openSync(dest, "r");
  try {
    fs.readSync(fd, buf, 0, buf.length, size - buf.length);
  } finally {
    fs.closeSync(fd);
  }
  const total = Number(
    buf.toString().trimEnd().split("\n").at(-1).split("\t")[3],
  );
  progress({
    phase: "scanning",
    scanned: 0,
    total: Number.isSafeInteger(total) ? total : null,
  });
  const stream = fs.createReadStream(dest);
  let footer,
    rows = 0,
    count = 0,
    owner,
    cls;
  const matches = [],
    seen = new Set();
  try {
    for await (const line of createInterface({
      input: stream,
      crlfDelay: Infinity,
    })) {
      const [key, kind, data, n] = line.split("\t");
      if (key === "END") {
        footer = { dex: Number(kind), classes: Number(data), rows: Number(n) };
        continue;
      }
      rows++;
      if (rows % 4096 === 0) {
        signal?.throwIfAborted();
        progress({ scanned: rows });
      }
      strings.update(line).update("\n");
      if (kind === "annotation") annotations.update(line).update("\n");
      if (a.kind !== "all" && a.kind !== kind) continue;
      if (owner !== key) {
        owner = key;
        cls = decode(key);
      }
      if (
        !cls.includes(a.filter) ||
        seen.has(key + ":" + kind) ||
        !test(decode(data))
      )
        continue;
      seen.add(key + ":" + kind);
      if (count++ >= a.offset && matches.length < a.limit)
        matches.push({ class_name: cls, kind });
    }
  } finally {
    stream.destroy();
  }
  if (!footer || footer.rows !== rows)
    throw Error("Incomplete DEX index; retry refresh:true");
  return {
    coverage:
      "Selected APK root classes*.dex, excluding kotlin.Metadata; raw DEX names",
    ...footer,
    match: a.regex ? "regex" : a.match,
    fingerprint: {
      version: "dex-ordered-1",
      classes: footer.classes,
      strings: strings.digest("hex"),
      annotations: annotations.digest("hex"),
    },
    count,
    matches,
  };
}
