import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { randomUUID } from "node:crypto";
import { z } from "zod";
import { base } from "./cache.mjs";
import { db, project, readResult } from "./project.mjs";
import { detect, labels, version, digest } from "./detectors.mjs";
const home = process.env.BINSCAN_WORKFLOW_HOME || path.join(base, "knowledge");
let globalDb;
function globalStore() {
  if (globalDb) return globalDb;
  fs.mkdirSync(home, { recursive: true });
  const g = new DatabaseSync(path.join(home, "patterns.db"));
  g.exec(`PRAGMA busy_timeout=3000;PRAGMA trusted_schema=OFF;PRAGMA temp_store=MEMORY;
 CREATE TABLE IF NOT EXISTS patterns(version TEXT,owner TEXT,fingerprint TEXT,label TEXT,state TEXT,PRIMARY KEY(version,owner,fingerprint));
 CREATE INDEX IF NOT EXISTS hits ON patterns(version,fingerprint);`);
  globalDb = g;
  return g;
}
export function initPatterns(local) {
  local.exec(`CREATE TABLE IF NOT EXISTS pattern_hits(id TEXT PRIMARY KEY,version TEXT,sha TEXT,fp TEXT,label TEXT,original TEXT,via TEXT,at TEXT,ref TEXT,sketch TEXT,state TEXT,note TEXT,updated INTEGER);
 CREATE INDEX IF NOT EXISTS per_file ON pattern_hits(version,sha);
 CREATE INDEX IF NOT EXISTS per_fp ON pattern_hits(version,fp);
 CREATE INDEX IF NOT EXISTS recent_shapes ON pattern_hits(version,updated DESC) WHERE via='normalized AST' AND state<>'rejected';
 CREATE TABLE IF NOT EXISTS pattern_scans(version TEXT,sha TEXT,scope TEXT,notes TEXT,PRIMARY KEY(version,sha,scope));`);
}
const owner = () =>
  z
    .string()
    .uuid()
    .parse(db.prepare("SELECT uid FROM workflow_owner").get().uid);
function publish(fps) {
  if (!fps.length) return;
  const g = globalStore(),
    uid = owner();
  const latest = db.prepare(
    `SELECT label,state FROM pattern_hits WHERE version=? AND fp=? ORDER BY state IN ('verified_local','rejected') DESC,updated DESC,rowid DESC LIMIT 1`,
  );
  const put = g.prepare("INSERT OR REPLACE INTO patterns VALUES(?,?,?,?,?)");
  g.exec("BEGIN IMMEDIATE");
  try {
    for (const fp of new Set(fps)) {
      const r = latest.get(version, fp);
      if (
        !/^[0-9a-f]{64}$/.test(fp) ||
        !labels.includes(r?.label) ||
        !["candidate", "verified_local", "rejected"].includes(r.state)
      )
        continue;
      put.run(version, uid, fp, r.label, r.state);
    }
    g.exec("COMMIT");
  } catch (e) {
    g.exec("ROLLBACK");
    throw e;
  }
}
function community(fp) {
  const rows = globalStore()
    .prepare(
      `SELECT label,state,count(*) n FROM patterns WHERE version=? AND fingerprint=? AND owner<>? GROUP BY label,state`,
    )
    .all(version, fp, owner());
  let verified = 0,
    rejected = 0,
    projects = 0;
  const votes = {};
  for (const x of rows) {
    projects += x.n;
    if (x.state === "verified_local") {
      verified += x.n;
      votes[x.label] = x.n;
    }
    if (x.state === "rejected") rejected += x.n;
  }
  const consensus =
    Object.keys(votes).length === 1 && verified >= 2 && !rejected
      ? Object.keys(votes)[0]
      : null;
  return { projects, verified, rejected, votes, consensus };
}
function snapshot(sha) {
  const rows = db
    .prepare(
      "SELECT id,label,fp AS fingerprint,via,at,ref,state,note FROM pattern_hits WHERE version=? AND sha=? ORDER BY rowid",
    )
    .all(version, sha);
  const dest = path.join(project.folder, "patterns", sha + ".json"),
    tmp = dest + "." + randomUUID() + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify({ version, items: rows }, null, 2), {
    flag: "wx",
  });
  fs.renameSync(tmp, dest);
}
const supported = [
  "triage",
  "web",
  "inventory",
  "dotnet",
  "list_classes",
  "get_class_source",
  "android",
  "package_info",
];
export function capture(tool, sha, p, result) {
  if (!supported.includes(tool) || !result.ref) return;
  const js = ["triage", "web"].includes(tool) && /\.[cm]?[jt]sx?$/i.test(p);
  const scope = js ? "script" : result.ref;
  const previous = db
    .prepare(
      "SELECT notes FROM pattern_scans WHERE version=? AND sha=? AND scope=?",
    )
    .get(version, sha, scope);
  let notes = [];
  if (!previous) {
    let source;
    if (js) {
      if (fs.statSync(p).size <= 4 * 1024 * 1024) {
        const bytes = fs.readFileSync(p);
        if (!bytes.includes(0)) source = bytes.toString("utf8");
        else notes.push("Binary input skipped");
      } else notes.push("AST exceeds 4 MiB");
    }
    const findings = detect(tool, result, source, p);
    notes.push(...findings.notes);
    const insert = db.prepare(
      `INSERT OR IGNORE INTO pattern_hits VALUES(?,?,?,?,?,?,?,?,?,?,'candidate','',?)`,
    );
    db.exec("BEGIN IMMEDIATE");
    try {
      for (const item of findings.items) {
        const { label, via, at, fingerprint, sketch } = item;
        insert.run(
          digest([version, sha, fingerprint]),
          version,
          sha,
          fingerprint,
          label,
          label,
          via,
          at,
          result.ref,
          JSON.stringify(sketch),
          Date.now(),
        );
      }
      db.prepare("INSERT INTO pattern_scans VALUES(?,?,?,?)").run(
        version,
        sha,
        scope,
        JSON.stringify(notes),
      );
      db.exec("COMMIT");
    } catch (e) {
      db.exec("ROLLBACK");
      throw e;
    }
    if (findings.items.length) {
      snapshot(sha);
      publish(findings.items.map((x) => x.fingerprint));
    }
  } else notes = JSON.parse(previous.notes);
  const summary = db
    .prepare(
      `SELECT label,count(*) n FROM pattern_hits WHERE version=? AND sha=? AND state<>'rejected' GROUP BY label ORDER BY n DESC`,
    )
    .all(version, sha);
  return {
    count: summary.reduce((n, r) => n + r.n, 0),
    labels: summary.slice(0, 8).map((r) => r.label),
    notes,
    advisoryOnly: true,
  };
}
function near(row, decoded) {
  if (row.via !== "normalized AST") return [];
  const sketch = new Set(JSON.parse(row.sketch));
  const matches = [];
  for (const other of db
    .prepare(
      `SELECT id,label,sketch FROM pattern_hits WHERE version=? AND via='normalized AST' AND fp<>? AND state<>'rejected' ORDER BY updated DESC,rowid LIMIT 300`,
    )
    .iterate(version, row.fp)) {
    let keys = decoded.get(other.id);
    if (!keys) {
      keys = JSON.parse(other.sketch);
      decoded.set(other.id, keys);
    }
    if (
      Math.min(keys.length, sketch.size) <
      0.65 * Math.max(keys.length, sketch.size)
    )
      continue;
    let overlap = 0;
    for (const k of keys) if (sketch.has(k)) overlap++;
    const score = overlap / (sketch.size + keys.length - overlap);
    if (score >= 0.65)
      matches.push({
        id: other.id,
        label: other.label,
        similarity: +score.toFixed(3),
      });
  }
  return matches.sort((a, b) => b.similarity - a.similarity).slice(0, 3);
}
export function installPatterns(register, execute) {
  register(
    "pattern",
    "List local matches and independent project votes for a staged file. Verify/reject by id with a private note. Similarity is not semantic proof.",
    {
      name: z.string(),
      action: z.enum(["scan", "verify", "reject", "reset"]).default("scan"),
      id: z
        .string()
        .regex(/^[a-f0-9]{64}$/)
        .optional(),
      label: z.enum(labels).optional(),
      note: z.string().trim().min(1).max(800).optional(),
      query: z.string().max(80).default(""),
      similar: z.boolean().default(false),
      offset: z.number().int().min(0).default(0),
      limit: z.number().int().min(1).max(30).default(10),
    },
    async (a) => {
      const t = await execute("triage", { name: a.name });
      if (t.patternWarning) throw Error(t.patternWarning);
      const sha = db
        .prepare("SELECT sha FROM jobs WHERE result=?")
        .get(t.ref)?.sha;
      if (!sha) throw Error("No artifact record");
      if (a.action === "scan") {
        const history = db
          .prepare(
            `SELECT tool,result FROM jobs WHERE sha=? AND state='done' AND tool IN ('inventory','list_classes','get_class_source','dotnet','android','package_info') AND NOT EXISTS(SELECT 1 FROM pattern_scans s WHERE s.version=? AND s.sha=jobs.sha AND s.scope=jobs.result) ORDER BY rowid DESC LIMIT 31`,
          )
          .all(sha, version);
        if (history.length > 30)
          t.patterns.notes.push("More historical pages available; scan again");
        for (const row of history.slice(0, 30)) {
          const old = readResult(row.result);
          if (old) capture(row.tool, sha, a.name, { ...old, ref: row.result });
        }
      }
      if (a.action !== "scan") {
        const row = db
          .prepare(
            "SELECT * FROM pattern_hits WHERE version=? AND sha=? AND id=?",
          )
          .get(version, sha, a.id ?? "");
        if (!row) throw Error("Expected match id for current artifact");
        if (a.action === "verify" && !readResult(row.ref))
          throw Error("Missing or corrupt source evidence");
        if (a.action !== "reset" && !a.note)
          throw Error("Explain local verification or rejection");
        if (a.label && (row.via !== "normalized AST" || a.action !== "verify"))
          throw Error("Only verified AST shapes can be relabeled");
        const state = {
          verify: "verified_local",
          reject: "rejected",
          reset: "candidate",
        }[a.action];
        db.prepare(
          "UPDATE pattern_hits SET label=?,state=?,note=?,updated=? WHERE id=?",
        ).run(
          a.action === "reset" ? row.original : (a.label ?? row.label),
          state,
          a.note ?? "",
          Date.now(),
          row.id,
        );
        snapshot(sha);
        publish([row.fp]);
      }
      const where = `FROM pattern_hits WHERE version=? AND sha=? AND (? IS NULL OR id=?) AND instr(lower(label),lower(?))>0`;
      const values = [version, sha, a.id ?? null, a.id ?? null, a.query];
      const count = db
        .prepare(`SELECT count(*) AS n ${where}`)
        .get(...values).n;
      const rows = db
        .prepare(
          `SELECT id,label,state,via,at,ref,fp,note${a.similar ? ",sketch" : ""} ${where} ORDER BY rowid LIMIT ? OFFSET ?`,
        )
        .all(...values, a.limit, a.offset);
      const decoded = new Map();
      const items = rows.map((r) => ({
        id: r.id,
        label: r.label,
        state: r.state,
        via: r.via,
        at: r.at,
        ref: r.ref,
        fingerprint: r.fp,
        note: r.note || undefined,
        community: community(r.fp),
        similar: a.similar ? near(r, decoded) : undefined,
      }));
      return {
        advisoryOnly: true,
        version,
        count,
        notes: t.patterns?.notes,
        items,
      };
    },
  );
  register(
    "pattern_stats",
    "Project and anonymous cross-project pattern counts. No source text or project paths.",
    {},
    () => {
      const counts = (rows) =>
        Object.fromEntries(rows.map((r) => [r.state, r.n]));
      const g = globalStore();
      return {
        version,
        local: counts(
          db
            .prepare(
              "SELECT state,count(*) n FROM pattern_hits WHERE version=? GROUP BY state",
            )
            .all(version),
        ),
        shared: counts(
          g
            .prepare(
              "SELECT state,count(*) n FROM patterns WHERE version=? GROUP BY state",
            )
            .all(version),
        ),
        ...g
          .prepare(
            "SELECT count(distinct owner) projects,count(distinct fingerprint) fingerprints FROM patterns WHERE version=?",
          )
          .get(version),
      };
    },
  );
}
