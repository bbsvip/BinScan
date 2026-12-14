import { randomUUID } from "node:crypto";
import { db, readResult, run } from "./project.mjs";
const tasks = new Map();
const pending = new Set();
// Called inside the foreground serialization boundary, before closing SQLite.
export async function drain() {
  for (const task of tasks.values()) if (running(task)) poll(task.job_id, true);
  await Promise.allSettled([...pending]);
}
const running = (t) => t.state === "running" || t.state === "cancelling";
function snapshot(t) {
  const { controller, finished, started, key, ...fields } = t;
  return {
    ...fields,
    progress: { ...t.progress },
    elapsed_ms: Math.max(
      0,
      Math.floor((finished ?? performance.now()) - started),
    ),
  };
}
export function recent() {
  return [...tasks.values()]
    .reverse()
    .sort((a, b) => Number(running(b)) - Number(running(a)))
    .map(snapshot);
}
export function busy(lane) {
  const t = [...tasks.values()].find(
    (t) => running(t) && (!lane || t.lane === lane),
  );
  return t ? { ...snapshot(t), busy: true } : null;
}
export function clearTasks() {
  if (busy()) throw Error("Active search");
  tasks.clear();
}
export function poll(id, cancel = false) {
  const t = tasks.get(id);
  if (!t) throw Error("Unknown session job");
  if (cancel && t.state === "running") {
    t.state = "cancelling";
    t.controller.abort();
  }
  return snapshot(t);
}
export function cached(key) {
  const row = db
    .prepare(
      "SELECT result FROM jobs WHERE key=? AND state='done' ORDER BY rowid DESC LIMIT 1",
    )
    .get(key);
  if (row) {
    const data = readResult(row.result);
    if (data) return { ...data, ref: row.result, reused: true };
  }
}
export function background(opts, fn) {
  const { key, refresh, tool } = opts,
    lane = tool === "search_strings" ? "dex" : "jadx";
  const prev = [...tasks.values()].reverse().find((t) => t.key === key);
  if (prev && running(prev)) return snapshot(prev);
  if (!refresh) {
    if (prev?.state === "failed")
      throw Error(prev.error + "; use refresh:true to retry");
    const hit = cached(key);
    if (hit) return hit;
  }
  const blocked = busy(lane);
  if (blocked) return { ...blocked, submitted: false };
  if (tasks.size >= 100)
    tasks.delete([...tasks.values()].find((t) => !running(t)).job_id);
  const controller = new AbortController(),
    signal = controller.signal;
  const job = {
    job_id: randomUUID(),
    key,
    tool,
    lane,
    state: "running",
    controller,
    started: performance.now(),
    result_ref: null,
    progress: {
      phase: "starting",
      unit: lane === "dex" ? "rows" : "classes",
      scanned: null,
      total: opts.total ?? null,
    },
  };
  tasks.set(job.job_id, job);
  const work = new Promise((resolve) => setImmediate(resolve)).then(
    async () => {
      try {
        const data = await run(opts, async () => {
          signal.throwIfAborted();
          const result = await fn(signal, (patch) =>
            Object.assign(job.progress, patch),
          );
          signal.throwIfAborted();
          return result;
        });
        Object.assign(job, {
          state: "done",
          ref: data.ref,
          result_ref: data.ref,
        });
        job.progress.phase = "done";
        job.progress.scanned =
          data.value?.scanned ??
          data.value?.indexed ??
          data.rows ??
          job.progress.scanned;
      } catch (e) {
        job.state = signal.aborted ? "cancelled" : "failed";
        if (!signal.aborted) job.error = String(e.message).slice(0, 400);
      } finally {
        job.finished = performance.now();
      }
    },
  );
  pending.add(work);
  work.then(
    () => pending.delete(work),
    () => pending.delete(work),
  );
  return snapshot(job);
}
