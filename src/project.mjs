import { initAndroid } from "./android.mjs";
import { initPatterns } from "./patterns.mjs";
import { initMemory, observe, backfill } from "./learning.mjs";
import { registry } from "./registry.mjs";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { DatabaseSync } from "node:sqlite";
import { createHash, randomUUID } from "node:crypto";
import { cache, setCache } from "./cache.mjs";
export const digest = (s) => createHash("sha256").update(s).digest("hex");
export async function hash(p) {
  const h = createHash("sha256");
  for await (const chunk of fs.createReadStream(p, {
    highWaterMark: 1024 * 1024,
  }))
    h.update(chunk);
  return h.digest("hex");
}
export let project, inputs, db;
export function close() {
  if (project)
    db.prepare(
      "UPDATE queue SET state='interrupted' WHERE pid=? AND state IN ('running','queued')",
    ).run(process.pid);
  db?.close();
  db = project = inputs = undefined;
}
export function open(root) {
  if (
    root.startsWith("\\\\") ||
    /[/\\](?:BraveSoftware|User Data)(?:[/\\]|$)/i.test(root)
  )
    throw Error("Select a dedicated local project");
  if (!path.isAbsolute(root))
    throw Error("Absolute existing project directory required");
  root = fs.realpathSync(root);
  if (
    !fs.statSync(root).isDirectory() ||
    root === path.parse(root).root ||
    root === os.homedir() ||
    root.startsWith("\\\\") ||
    /[/\\](?:\.binscan|BraveSoftware|User Data)(?:[/\\]|$)/i.test(root)
  )
    throw Error("Select a dedicated project directory");
  const folder = path.join(root, ".binscan");
  for (const sub of [
    "",
    "inputs",
    "analysis",
    "scripts",
    "workflows",
    "patterns",
    "evidence",
    "reports",
    "android",
    "runtime",
    "jobs",
  ]) {
    const p = path.join(folder, sub);
    fs.mkdirSync(p, { recursive: true });
    if (fs.realpathSync(p) !== p || fs.lstatSync(p).isSymbolicLink())
      throw Error("Linked project directory refused");
  }
  const ignore = path.join(folder, ".gitignore");
  if (!fs.existsSync(ignore)) fs.writeFileSync(ignore, "*\n", { flag: "wx" });
  const id = digest(
    process.platform === "win32" ? root.toLowerCase() : root,
  ).slice(0, 32);
  setCache(id);
  const database = path.join(folder, "knowledge.db");
  if (fs.existsSync(database) && fs.lstatSync(database).isSymbolicLink())
    throw Error("Linked database refused");
  db = new DatabaseSync(database);
  db.exec(`PRAGMA busy_timeout=5000; PRAGMA temp_store=MEMORY; PRAGMA trusted_schema=OFF;
 CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY,key TEXT,tool TEXT,artifact TEXT,sha TEXT,state TEXT,created TEXT,result TEXT);
 CREATE TABLE IF NOT EXISTS queue(id TEXT PRIMARY KEY,batch TEXT,pid INTEGER,tool TEXT,name TEXT,refresh INTEGER,state TEXT,ref TEXT,error TEXT);
 CREATE TABLE IF NOT EXISTS integrity(ref TEXT PRIMARY KEY,sha TEXT);
 CREATE TABLE IF NOT EXISTS owners(id TEXT PRIMARY KEY,pid INTEGER);
 CREATE INDEX IF NOT EXISTS jobkey ON jobs(key,state);
 CREATE TABLE IF NOT EXISTS edges(id TEXT PRIMARY KEY,subject TEXT,relation TEXT,object TEXT,source TEXT,kind TEXT);
 CREATE INDEX IF NOT EXISTS from_node ON edges(subject);
 CREATE INDEX IF NOT EXISTS to_node ON edges(object);
 CREATE VIRTUAL TABLE IF NOT EXISTS docs USING fts5(id UNINDEXED,body);`);
  for (const { pid } of db
    .prepare(
      "SELECT pid FROM queue WHERE state IN ('queued','running') UNION SELECT pid FROM owners",
    )
    .all()) {
    if (!Number.isSafeInteger(pid) || pid <= 0) continue;
    try {
      process.kill(pid, 0);
      continue;
    } catch (e) {
      if (e.code !== "ESRCH") continue;
    }
    db.prepare(
      "UPDATE queue SET state='interrupted' WHERE pid=? AND state IN ('running','queued')",
    ).run(pid);
    db.prepare(
      "UPDATE jobs SET state='interrupted' WHERE state='running' AND id IN (SELECT id FROM owners WHERE pid=?)",
    ).run(pid);
    db.prepare("DELETE FROM owners WHERE pid=?").run(pid);
  }
  initMemory(db);
  initPatterns(db);
  initAndroid(db);
  inputs = path.join(folder, "inputs");
  project = { root, folder, inputs, cache, id };
  try {
    project.learnedOnOpen = backfill(db, project, readResult);
  } catch (e) {
    project.learningWarning = e.message.slice(0, 180);
  }
  return project;
}
export function edge(a) {
  const id = digest(JSON.stringify(a));
  const r = db
    .prepare("INSERT OR IGNORE INTO edges VALUES(?,?,?,?,?,?)")
    .run(id, a.subject, a.relation, a.object, a.source, a.kind);
  if (r.changes) {
    index(id, a);
    if (!db.isTransaction)
      fs.writeFileSync(
        path.join(project.folder, "evidence", id + ".json"),
        JSON.stringify(a, null, 2),
        { flag: "wx" },
      );
  }
  return { id };
}
function index(id, data) {
  const s = JSON.stringify(data);
  const stmt = db.prepare("INSERT INTO docs VALUES(?,?)");
  for (let n = 0; n < s.length; n += 8192) stmt.run(id, s.slice(n, n + 8192));
}
export function search({ query, graph, limit, offset }) {
  if (graph)
    return {
      rows: db
        .prepare(
          "SELECT * FROM edges WHERE instr(lower(subject||' '||relation||' '||object||' '||source),lower(?))>0 LIMIT ? OFFSET ?",
        )
        .all(query, limit, offset),
    };
  return {
    rows: db
      .prepare(
        "SELECT id,snippet(docs,1,'[',']','…',24) excerpt FROM docs WHERE docs MATCH ? ORDER BY rank LIMIT ? OFFSET ?",
      )
      .all('"' + query.replaceAll('"', '""') + '"', limit, offset),
  };
}
export function readResult(ref) {
  if (!/^analysis\/[a-f0-9-]{36}\.json$/.test(ref))
    throw Error("Invalid result ref");
  const p = path.join(project.folder, ref);
  if (!fs.existsSync(p) || fs.lstatSync(p).isSymbolicLink()) return;
  const expected = db.prepare("SELECT sha FROM integrity WHERE ref=?").get(ref);
  if (!expected || !fs.lstatSync(p).isFile()) return;
  const body = fs.readFileSync(p, "utf8");
  if (expected.sha !== digest(body)) return;
  try {
    return JSON.parse(body);
  } catch {
    return undefined;
  }
}
export async function run({ tool, name, sha, key, refresh }, fn) {
  const old = db
    .prepare(
      "SELECT result FROM jobs WHERE key=? AND state='done' ORDER BY rowid DESC LIMIT 1",
    )
    .get(key);
  if (old && !refresh) {
    const data = readResult(old.result);
    if (
      data &&
      (!data.directory ||
        fs.existsSync(
          path.join(
            project.folder,
            "android",
            path.basename(data.directory),
            "AndroidManifest.xml",
          ),
        ))
    )
      return { ...data, reused: true, ref: old.result };
  }
  const id = randomUUID(),
    ref = `analysis/${id}.json`;
  // A crash cannot leave a running job without an owner for recovery.
  db.exec("BEGIN IMMEDIATE");
  try {
    db.prepare("INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?)").run(
      id,
      key,
      tool,
      name,
      sha,
      "running",
      new Date().toISOString(),
      null,
    );
    db.prepare("INSERT INTO owners VALUES(?,?)").run(id, process.pid);
    db.exec("COMMIT");
  } catch (e) {
    db.exec("ROLLBACK");
    throw e;
  }
  try {
    const data = await fn();
    if (data?.isError) throw Error(data.content?.[0]?.text ?? "Provider error");
    fs.writeFileSync(
      path.join(project.folder, "jobs", id + ".json"),
      JSON.stringify(
        {
          tool,
          name,
          sha,
          ref,
          key,
          configuredVersions: Object.fromEntries(
            Object.entries(registry)
              .filter(([, r]) => r.enabled)
              .map(([k, r]) => [k, r.version]),
          ),
        },
        null,
        2,
      ),
      { flag: "wx" },
    );
    const body = JSON.stringify(data, null, 2);
    fs.writeFileSync(path.join(project.folder, ref), body, { flag: "wx" });
    db.exec("BEGIN IMMEDIATE");
    try {
      db.prepare("UPDATE jobs SET state='done',result=? WHERE id=?").run(
        ref,
        id,
      );
      db.prepare("INSERT INTO integrity VALUES(?,?)").run(ref, digest(body));
      index(ref, data);
      const link = (relation, object) => {
        if (object)
          edge({
            subject: name,
            relation,
            object: String(object),
            source: ref,
            kind: "OBSERVED",
          });
      };
      if (tool === "android")
        for (const [kind, item] of data.components ?? []) link(kind, item);
      if (tool === "list_classes")
        for (const item of data.value?.items ?? [])
          if (typeof item === "string") link("class", item);
      if (tool === "package_info") {
        link("entry", data.main);
        for (const item of data.rows ?? [])
          link("member", item.name ?? item[0]);
      }
      if (tool === "dotnet")
        for (const m of data.text.matchAll(/^Class (.+)$/gm))
          link("class", m[1]);
      if (tool === "web")
        for (const row of data.rows ?? [])
          if (row[3])
            edge({
              subject: name,
              relation: row[2],
              object: String(row[3]),
              source: `${ref}:${row[0]}`,
              kind: "OBSERVED",
            });
      if (tool === "inventory")
        for (const [member] of data.entries ?? [])
          edge({
            subject: name,
            relation: "contains",
            object: member,
            source: ref,
            kind: "OBSERVED",
          });
      db.exec("COMMIT");
    } catch (e) {
      db.exec("ROLLBACK");
      throw e;
    }
    try {
      observe(db, project, sha, readResult);
    } catch (e) {
      return {
        ...data,
        reused: false,
        ref,
        workflowWarning: "Workflow sync pending: " + e.message.slice(0, 120),
      };
    }
    return { ...data, reused: false, ref };
  } catch (e) {
    db.prepare("UPDATE jobs SET state=? WHERE id=?").run(
      e.name === "AbortError" ? "cancelled" : "failed",
      id,
    );
    throw e;
  } finally {
    db.prepare("DELETE FROM owners WHERE id=?").run(id);
  }
}
