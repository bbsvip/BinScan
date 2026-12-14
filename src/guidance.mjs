import {
  routes,
  suggestions,
  memorySchema,
  recall,
  community,
} from "./learning.mjs";
import { db, project, readResult } from "./project.mjs";
export { suggestions };
import { DatabaseSync } from "node:sqlite";
import { z } from "zod";
import { inventory, ids } from "./registry.mjs";
import { doctor } from "./health.mjs";
const kb = new DatabaseSync(":memory:");
kb.exec(
  'CREATE VIRTUAL TABLE guides USING fts5(id,title,body,tokenize="unicode61 remove_diacritics 2")',
);
for (const r of routes)
  kb.prepare("INSERT INTO guides VALUES(?,?,?)").run(r.id, r.title, r.body);
export function guidance(register, execute) {
  register(
    "providers",
    "Configured versions and local availability. No engine launch.",
    { id: z.enum(ids).optional() },
    (a) => {
      const all = inventory();
      return a.id ? all[a.id] : all;
    },
  );
  register(
    "doctor",
    "Offline checks: quick paths, standard versions, full isolated test fixtures. No physical devices.",
    { mode: z.enum(["quick", "standard", "full"]).default("quick") },
    doctor,
  );
  register(
    "knowledge",
    "Search technical guides; an exact type id includes aggregate workflow statistics. Specify id for full note.",
    {
      id: z.string().max(80).optional(),
      query: z.string().max(200).default(""),
      limit: z.number().int().min(1).max(20).default(5),
    },
    (a) => {
      if (a.id) {
        const r = routes.find((x) => x.id === a.id);
        if (!r) throw Error("Unknown knowledge id");
        return { ...r, community: community(db, r.id) };
      }
      const tokens = a.query.match(/[\p{L}\p{N}]+/gu)?.slice(0, 12) ?? [];
      const hits = tokens.length
        ? kb
            .prepare(
              "SELECT id,title FROM guides WHERE guides MATCH ? ORDER BY bm25(guides,10,5,1) LIMIT ?",
            )
            .all(tokens.map((t) => `"${t}"*`).join(" OR "), a.limit)
        : routes.slice(0, a.limit).map(({ id, title }) => ({ id, title }));
      return { hits };
    },
  );
  register(
    "workflow",
    "Suggest optional local and cross-project workflows by type. Save ordered static result refs with a goal and private note, or reject a stored route. Verified requires a note. Never runs suggested tools.",
    memorySchema,
    async (a) => {
      const t = await execute("triage", { name: a.name }),
        status = inventory();
      const mapped = {
        android: "apktool",
        dotnet: "ilspy",
        "analyze:zword": "zword",
        "analyze:jadx": "jadx",
      };
      const learned = recall(db, project, t, a, readResult);
      return {
        advisoryOnly: true,
        ...learned,
        ref: t.ref,
        notes: t.notes,
        patterns: t.patterns,
        patternWarning: t.patternWarning,
        candidates: t.candidates.map(({ format, confidence }) => ({
          format,
          confidence,
        })),
        routes: [...new Set([learned.type, ...suggestions(t)])].map((id) => {
          const { title, steps } = routes.find((r) => r.id === id);
          return {
            id,
            title,
            steps,
            unavailable: steps.filter(
              (s) => mapped[s] && !status[mapped[s]].available,
            ),
          };
        }),
      };
    },
  );
}
