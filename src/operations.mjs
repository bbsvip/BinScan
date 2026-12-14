import { poll, recent } from "./search-jobs.mjs";
import fs from "node:fs";
import path from "node:path";
import { randomUUID } from "node:crypto";
import { z } from "zod";
import { inventory } from "./registry.mjs";
import { db, project } from "./project.mjs";

// Jobs share the same serialization boundary as foreground calls. No replay of
// device actions or stateful provider operations; switch only between tasks.
const eligible = [
  "triage",
  "inventory",
  "web",
  "dotnet",
  "package_info",
  "android",
  "crosscheck",
];
export function installOperations(register, serial, execute) {
  const scheduled = new WeakSet();
  function schedule() {
    const owner = project;
    if (scheduled.has(owner)) return;
    scheduled.add(owner);
    setImmediate(() =>
      serial(async () => {
        scheduled.delete(owner);
        if (project !== owner) return;
        const row = db
          .prepare(
            "UPDATE queue SET state='running' WHERE id=(SELECT id FROM queue WHERE state='queued' AND pid=? ORDER BY rowid LIMIT 1) RETURNING *",
          )
          .get(process.pid);
        if (!row) return;
        try {
          const data = await execute(row.tool, {
            name: row.name,
            refresh: !!row.refresh,
          });
          if (!data.ref) throw Error("No persisted result");
          db.prepare("UPDATE queue SET state='done',ref=? WHERE id=?").run(
            data.ref,
            row.id,
          );
        } catch (e) {
          db.prepare("UPDATE queue SET state='failed',error=? WHERE id=?").run(
            String(e.message).slice(0, 300),
            row.id,
          );
        }
        schedule();
      }).catch((e) => console.error("Queue stopped:", e.message)),
    );
  }
  register(
    "jobs",
    "Queue up to 20 static file analyses, list recent tasks, or cancel pending tasks in a batch. Use job_id to poll or cancel session searches; ordinary running batch tasks finish.",
    {
      action: z.enum(["enqueue", "list", "cancel"]).default("list"),
      job_id: z.string().uuid().optional(),
      batch: z.string().uuid().optional(),
      tasks: z
        .array(
          z
            .object({
              tool: z.enum(eligible),
              name: z.string().min(1).max(255),
              refresh: z.boolean().default(false),
            })
            .strict(),
        )
        .min(1)
        .max(20)
        .optional(),
    },
    (a) => {
      if (a.job_id) return poll(a.job_id, a.action === "cancel");
      let batch = a.batch;
      if (a.action === "enqueue") {
        if (!a.tasks) throw Error("Provide tasks");
        batch = randomUUID();
        db.exec("BEGIN IMMEDIATE");
        try {
          const add = db.prepare(
            "INSERT INTO queue(id,batch,pid,tool,name,refresh,state) VALUES(?,?,?,?,?,?,'queued')",
          );
          for (const item of a.tasks)
            add.run(
              randomUUID(),
              batch,
              process.pid,
              item.tool,
              item.name,
              Number(item.refresh),
            );
          db.exec("COMMIT");
        } catch (e) {
          db.exec("ROLLBACK");
          throw e;
        }
        schedule();
      }
      if (a.action === "cancel") {
        if (!batch) throw Error("Provide batch");
        db.prepare(
          "UPDATE queue SET state='cancelled' WHERE batch=? AND state='queued' AND pid=?",
        ).run(batch, process.pid);
      }
      const rows = batch
        ? db
            .prepare("SELECT * FROM queue WHERE batch=? ORDER BY rowid")
            .all(batch)
        : db.prepare("SELECT * FROM queue ORDER BY rowid DESC LIMIT 30").all();
      return {
        batch,
        rows: batch ? rows : [...recent().slice(0, 15), ...rows].slice(0, 30),
      };
    },
  );
  register(
    "graph",
    "Bounded traversal of stored evidence, not proof of runtime calls. Edges keep their sources and confidence.",
    {
      seed: z.string().min(1),
      depth: z.number().int().min(1).max(5).default(2),
      limit: z.number().int().min(1).max(100).default(30),
      direction: z.enum(["both", "out", "in"]).default("both"),
    },
    (a) => {
      const edges = [],
        seen = new Set(),
        nodes = new Set([a.seed]),
        frontier = [[a.seed, 0]];
      const stmt = db.prepare(
        `SELECT * FROM edges WHERE ${a.direction === "both" ? "subject=? OR object=?" : a.direction === "out" ? "subject=?" : "object=?"} ORDER BY rowid DESC LIMIT ?`,
      );
      for (const [node, depth] of frontier) {
        if (depth >= a.depth) continue;
        for (const row of stmt.all(
          ...(a.direction === "both" ? [node, node] : [node]),
          a.limit + 1,
        )) {
          if (seen.has(row.id)) continue;
          if (edges.length === a.limit) return { edges, truncated: true };
          seen.add(row.id);
          edges.push({ ...row, depth: depth + 1 });
          const next = row.subject === node ? row.object : row.subject;
          if (!nodes.has(next)) {
            nodes.add(next);
            frontier.push([next, depth + 1]);
          }
        }
      }
      return { edges, truncated: false };
    },
  );
  register(
    "report",
    "Save a Markdown snapshot of recent project jobs and evidence without dumping raw analysis or running providers.",
    { limit: z.number().int().min(1).max(500).default(100) },
    (a) => {
      const jobs = db
        .prepare(
          "SELECT id,tool,artifact,sha,state,result,created FROM jobs ORDER BY rowid DESC LIMIT ?",
        )
        .all(a.limit);
      const edges = db
        .prepare(
          "SELECT kind,subject,relation,object,source FROM edges ORDER BY rowid DESC LIMIT ?",
        )
        .all(a.limit);
      const ref = `reports/${randomUUID()}.md`;
      const lines = (rows) =>
        rows.map((r) => "    " + JSON.stringify(r)).join("\n");
      const counts = db
        .prepare("SELECT state,count(*) count FROM jobs GROUP BY state")
        .all();
      const conflicts = edges.filter((e) => e.kind === "CONFLICT");
      const env = Object.entries(inventory()).map(([id, t]) => ({
        id,
        version: t.configuredVersion,
        available: t.available,
      }));
      const text = `# BinScan — ${new Date().toISOString()}

## Summary
Project ID: ${project.id}. Recent jobs: ${jobs.length}. Recent relationships: ${edges.length}. Conflicts in selection: ${conflicts.length}.

${lines(counts)}

## Current environment (configured, not historical)
${lines(env)}

## Artifact hashes, jobs and result references
${lines(jobs)}

## Evidence and provenance
${lines(edges)}

## Conflicts requiring review
${lines(conflicts) || "None recorded in selection."}

## Coverage and limitations
Each section is limited to ${a.limit} recent records. Different builds may share filenames. Check SHA256 and source references before drawing conclusions. See jobs/<id>.json for configured versions at analysis time. Static observations are not runtime verification. Blank coverage does not imply absence.
`;
      fs.writeFileSync(path.join(project.folder, ref), text, { flag: "wx" });
      return { ref, jobs: jobs.length, edges: edges.length };
    },
  );
}
