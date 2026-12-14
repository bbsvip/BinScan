import fs from "node:fs";
import path from "node:path";
import { randomUUID } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { z } from "zod";
import { base } from "./cache.mjs";
export const routes = JSON.parse(
  fs.readFileSync(new URL("../config/routes.json", import.meta.url), "utf8"),
);
const types = routes.map((r) => r.id);
export function suggestions(t) {
  const hits = new Set();
  for (const c of t.candidates ?? []) {
    const format = c.format.toLowerCase();
    for (const r of routes)
      if (
        r.match.some((m) => (m === "pe" ? format === "pe" : format.includes(m)))
      )
        hits.add(r.id);
  }
  return hits.size ? [...hits] : ["general.unknown"];
}
const goals = [
  "general",
  "structure",
  "resources",
  "dependencies",
  "compatibility",
  "comparison",
  "troubleshooting",
];
const tags = [
  "source-map",
  "split-package",
  "mixed-mode",
  "native-members",
  "external-resources",
  "onefile",
  "onedir",
  "installer",
  "missing-symbols",
  "incomplete",
  "version-mismatch",
  "manual-review",
];
const steps = [
  "inventory",
  "web",
  "package_info",
  "android",
  "dotnet",
  "crosscheck",
  "analyze:jadx",
  "analyze:zword",
];
const step = (tool) =>
  steps.includes(tool)
    ? tool
    : /^(load_apk|list_classes|get_|resolve_class|search_strings|search_code|search_classes|search_method)/.test(
          tool,
        )
      ? "analyze:jadx"
      : /^(inspect_artifact|preview_native_|decompile_at|read_pe_|read_symbols|read_native_bytes)/.test(
            tool,
          )
        ? "analyze:zword"
        : null;
export const memorySchema = {
  name: z.string(),
  action: z.enum(["suggest", "save", "reject"]).default("suggest"),
  goal: z.enum(goals).optional(),
  type: z.enum(types).optional(),
  state: z.enum(["observed", "verified"]).optional(),
  refs: z.array(z.string().max(256)).min(1).max(24).optional(),
  note: z.string().trim().max(1000).optional(),
  tags: z.array(z.enum(tags)).max(8).optional(),
  limit: z.number().int().min(1).max(8).default(3),
};
const home = process.env.BINSCAN_WORKFLOW_HOME || path.join(base, "knowledge");
let globalDb;
function shared() {
  if (globalDb) return globalDb;
  fs.mkdirSync(home, { recursive: true });
  const g = new DatabaseSync(path.join(home, "workflows.db"));
  g.exec(`PRAGMA busy_timeout=3000; PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;
 CREATE TABLE IF NOT EXISTS votes(owner TEXT, type TEXT, goal TEXT, steps TEXT, state TEXT, tags TEXT, PRIMARY KEY(owner,type,goal,steps));
 CREATE INDEX IF NOT EXISTS by_type ON votes(type,goal);`);
  globalDb = g;
  return g;
}
export function initMemory(db) {
  db.exec(`CREATE INDEX IF NOT EXISTS by_artifact ON jobs(sha,state);
 CREATE TABLE IF NOT EXISTS workflow_owner(singleton INTEGER PRIMARY KEY CHECK(singleton=1),uid TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS workflows(sha TEXT,goal TEXT,type TEXT,state TEXT,steps TEXT,refs TEXT,tags TEXT,note TEXT,updated TEXT,manual INTEGER,PRIMARY KEY(sha,goal));
 CREATE INDEX IF NOT EXISTS workflows_type ON workflows(type,goal);`);
  db.prepare("INSERT OR IGNORE INTO workflow_owner VALUES(1,?)").run(
    randomUUID(),
  );
}
function owner(db) {
  return db?.prepare("SELECT uid FROM workflow_owner").get()?.uid;
}
const rank = { verified: 3, rejected: 2, observed: 1 };
function validList(text, allowed) {
  const a = JSON.parse(text);
  return Array.isArray(a) && a.every((x) => allowed.includes(x)) ? a : null;
}
// Publish only bounded vocabulary. Never forward names, hashes, text, parameters, refs or project paths.
function publish(db) {
  const id = z.string().uuid().parse(owner(db));
  const g = shared();
  g.exec("BEGIN IMMEDIATE");
  try {
    const rows = db
      .prepare(
        "SELECT type,goal,steps,state,tags FROM workflows ORDER BY manual DESC, updated DESC, rowid DESC",
      )
      .all();
    g.prepare("DELETE FROM votes WHERE owner=?").run(id);
    const put = g.prepare("INSERT OR IGNORE INTO votes VALUES(?,?,?,?,?,?)");
    for (const row of rows) {
      if (
        !types.includes(row.type) ||
        row.type === "general.unknown" ||
        !goals.includes(row.goal) ||
        !Object.hasOwn(rank, row.state)
      )
        continue;
      const seq = validList(row.steps, steps),
        labels = validList(row.tags, tags);
      if (!seq?.length || !labels) continue;
      put.run(
        id,
        row.type,
        row.goal,
        JSON.stringify(seq),
        row.state,
        JSON.stringify(labels),
      );
    }
    g.exec("COMMIT");
  } catch (e) {
    g.exec("ROLLBACK");
    throw e;
  }
}
export function community(db, type, goal, limit = 3) {
  const rows = shared()
    .prepare(
      `SELECT goal,steps,state,tags FROM votes WHERE type=? AND owner<>? AND (? IS NULL OR goal=?)`,
    )
    .all(type, owner(db) ?? "", goal ?? null, goal ?? null);
  const groups = new Map();
  for (const r of rows) {
    const key = r.goal + "|" + r.steps;
    const item = groups.get(key) ?? {
      goal: r.goal,
      steps: JSON.parse(r.steps),
      projects: 0,
      verified: 0,
      observed: 0,
      rejected: 0,
      tags: {},
    };
    item.projects++;
    item[r.state]++;
    if (r.state !== "rejected")
      for (const tag of JSON.parse(r.tags))
        item.tags[tag] = (item.tags[tag] ?? 0) + 1;
    groups.set(key, item);
  }
  const score = (x) => x.verified * 4 + x.observed - x.rejected * 3;
  return [...groups.values()]
    .filter((x) => score(x) > 0)
    .sort((a, b) => score(b) - score(a) || b.verified - a.verified)
    .slice(0, limit);
}
function getGeneralType(db, sha) {
  return db
    .prepare("SELECT type FROM workflows WHERE sha=? AND goal='general'")
    .get(sha)?.type;
}
function history(db, sha) {
  return db
    .prepare(
      "SELECT tool,result FROM jobs WHERE sha=? AND state='done' ORDER BY rowid",
    )
    .all(sha);
}
function unpack(row) {
  return {
    ...row,
    steps: JSON.parse(row.steps),
    refs: JSON.parse(row.refs),
    tags: JSON.parse(row.tags),
  };
}
function persist(db, project, sha, row, sync = true) {
  const record = { ...row, updated: new Date().toISOString() };
  db.prepare(
    `INSERT OR REPLACE INTO workflows VALUES(?,?,?,?,?,?,?,?,?,?)`,
  ).run(
    sha,
    row.goal,
    row.type,
    row.state,
    JSON.stringify(row.steps),
    JSON.stringify(row.refs),
    JSON.stringify(row.tags),
    row.note,
    record.updated,
    row.manual,
  );
  const dest = path.join(
      project.folder,
      "workflows",
      sha + "-" + row.goal + ".json",
    ),
    tmp = dest + "." + randomUUID() + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify({ sha, ...record }, null, 2), {
    flag: "wx",
  });
  fs.renameSync(tmp, dest);
  if (sync) publish(db);
}
function sequence(rows) {
  const seen = new Map();
  for (const r of rows) {
    const k = step(r.tool);
    if (k) seen.set(k, r.result);
  }
  return { steps: [...seen.keys()], refs: [...seen.values()] };
}
export function observe(db, project, sha, readResult, sync = true) {
  if (!/^[a-f0-9]{64}$/.test(sha)) return;
  const old = db
    .prepare("SELECT * FROM workflows WHERE sha=? AND goal='general'")
    .get(sha);
  if (old?.manual) return;
  const rows = history(db, sha),
    triage = rows.findLast((x) => x.tool === "triage");
  if (!triage) return;
  const t = readResult(triage.result);
  if (!t) return;
  const seq = sequence(rows);
  if (!seq.steps.length) return;
  let type = suggestions(t)[0];
  if (type === "native.pe" || type === "general.unknown") {
    const pkg = rows.findLast((r) => r.tool === "package_info");
    if (pkg) {
      const format = readResult(pkg.result)?.format;
      type =
        {
          "Nuitka candidate": "python.nuitka",
          "PyInstaller candidate": "python.pyinstaller",
          ASAR: "electron.asar",
        }[format] ?? type;
    }
  }
  if (old?.refs === JSON.stringify(seq.refs) && old.type === type) return;
  persist(
    db,
    project,
    sha,
    {
      goal: "general",
      state: "observed",
      ...seq,
      tags: [],
      note: "",
      type,
      manual: 0,
    },
    sync,
  );
  return true;
}
export function backfill(db, project, readResult) {
  let learned = 0;
  const rows = db
    .prepare(
      "SELECT DISTINCT sha FROM jobs WHERE tool='triage' AND state='done'",
    )
    .all();
  for (const { sha } of rows)
    if (observe(db, project, sha, readResult, false)) learned++;
  if (rows.length || db.prepare("SELECT 1 FROM workflows LIMIT 1").get())
    publish(db);
  return learned;
}
export function recall(db, project, t, a, readResult) {
  const sha = db
    .prepare(
      "SELECT sha FROM jobs WHERE result=? AND tool='triage' AND state='done'",
    )
    .get(t.ref)?.sha;
  if (!/^[a-f0-9]{64}$/.test(sha)) throw Error("Missing triage provenance");
  if (a.action === "suggest") observe(db, project, sha, readResult);
  const goal = a.goal ?? "general";
  const get = () =>
    db.prepare("SELECT * FROM workflows WHERE sha=? AND goal=?").get(sha, goal);
  const prior = get();
  const type =
    a.type ?? prior?.type ?? getGeneralType(db, sha) ?? suggestions(t)[0];
  if (!types.includes(type)) throw Error("Unknown workflow type");
  if (a.action === "save") {
    if (!a.refs) throw Error("Provide ordered result refs for this artifact");
    const byRef = new Map(history(db, sha).map((r) => [r.result, r]));
    const rows = a.refs.map((ref) => {
      const row = byRef.get(ref);
      if (!row) {
        const other = db
          .prepare("SELECT sha,state FROM jobs WHERE result=?")
          .get(ref);
        throw Error(
          `${ref}: ${!other ? "not a known static-analysis result" : other.sha !== sha ? "different artifact" : "not a completed static-analysis result"}`,
        );
      }
      if (!step(row.tool))
        throw Error(`${ref}: unsupported static operation ${row.tool}`);
      if (!readResult(ref)) throw Error(`${ref}: missing or corrupt result`);
      return row;
    });
    const state = a.state ?? "observed";
    if (state === "verified" && !a.note)
      throw Error("Provide a project-local verification note");
    persist(db, project, sha, {
      goal,
      type,
      state,
      steps: rows.map((r) => step(r.tool)),
      refs: a.refs,
      tags: [...new Set(a.tags)].sort(),
      note: a.note ?? "",
      manual: 1,
    });
  } else if (a.action === "reject") {
    if (!prior) throw Error("No saved workflow for this goal");
    const { sha: _, ...row } = unpack(prior);
    persist(db, project, sha, {
      ...row,
      state: "rejected",
      note: a.note ?? row.note,
      manual: 1,
    });
  }
  const local = db
    .prepare(
      `SELECT *,sha=? AS exact FROM workflows WHERE (sha=? OR (type=? AND type!='general.unknown')) AND (? IS NULL OR goal=?) AND state!='rejected' ORDER BY exact DESC,state='verified' DESC,updated DESC LIMIT ?`,
    )
    .all(sha, sha, type, a.goal ?? null, a.goal ?? null, a.limit)
    .map((r) => {
      const { sha: _, manual, ...v } = unpack(r);
      return { ...v, exact: !!v.exact };
    });
  const blocked = db
    .prepare(
      "SELECT goal,steps FROM workflows WHERE sha=? AND state='rejected'",
    )
    .all(sha);
  const allowed = (r) =>
    !blocked.some(
      (b) => b.goal === r.goal && b.steps === JSON.stringify(r.steps),
    );
  let common = [],
    warning;
  try {
    common = community(db, type, a.goal, a.limit + blocked.length)
      .filter(allowed)
      .slice(0, a.limit);
  } catch {
    warning = "Shared history unavailable; using local evidence";
  }
  return {
    type,
    warning,
    local: local.filter(allowed),
    community: common,
    recorded: get()?.state,
  };
}
