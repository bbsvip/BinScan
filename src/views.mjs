import { z } from "zod";
export const views = {
  output_mode: z
    .enum([
      "overview",
      "summary",
      "outline",
      "focused",
      "interface",
      "full",
      "diff",
      "reference",
    ])
    .default("full"),
  max_chars: z.number().int().min(64).max(20000).default(20000),
  focus: z.string().trim().min(1).max(160).optional(),
};
function excerpt(obj, max) {
  const raw = JSON.stringify(obj);
  if (raw.length <= max) return raw;
  if (max < 160) return JSON.stringify({ truncated: true, length: raw.length });
  const core = {
    ref: obj.ref,
    reused: obj.reused,
    truncated: true,
    length: raw.length,
  };
  let lo = 0,
    hi = Math.min(raw.length, max);
  const encode = (n) => JSON.stringify({ ...core, excerpt: raw.slice(0, n) });
  while (lo < hi) {
    const n = Math.ceil((lo + hi) / 2);
    if (encode(n).length > max) hi = n - 1;
    else lo = n;
  }
  return encode(lo);
}
export function view(tool, data, { output_mode: mode, focus, max_chars: max }) {
  if (
    data?.job_id &&
    (data.busy || ["running", "cancelling"].includes(data.state))
  ) {
    const raw = JSON.stringify(data);
    if (!max || raw.length <= max) return raw;
    const { job_id, state, busy, elapsed_ms, submitted } = data;
    const compact = JSON.stringify({
      job_id,
      state,
      busy,
      elapsed_ms,
      submitted,
    });
    return compact.length <= max ? compact : JSON.stringify({ job_id });
  }
  if (!mode || mode === "full" || mode === "diff")
    return excerpt(data, max ?? 20000);
  const meta = {
    ref: data.ref,
    reused: data.reused,
    live: data.live,
    splits: mode === "reference" ? undefined : data.splits,
    patterns: mode === "reference" ? undefined : data.patterns,
    patternWarning: data.patternWarning,
  };
  if (mode === "reference") {
    if (!data.ref) throw Error("No persisted result for this operation");
    return excerpt(meta, max);
  }
  const value = data.value ?? data;
  const fields = Object.entries(value ?? {}).filter(
    ([k]) => !["ref", "reused", "live"].includes(k),
  );
  const sizes = Object.fromEntries(
    fields.filter(([, v]) => Array.isArray(v)).map(([k, v]) => [k, v.length]),
  );
  const facts = Object.fromEntries(
    fields.filter(
      ([, v]) =>
        typeof v === "number" ||
        typeof v === "boolean" ||
        (typeof v === "string" && v.length < 120),
    ),
  );
  if (tool === "workflow" && ["summary", "overview"].includes(mode))
    return excerpt(
      {
        advisoryOnly: true,
        type: data.type,
        patterns: data.patterns,
        patternWarning: data.patternWarning,
        recorded: data.recorded,
        local: data.local.map(({ exact, state, goal, steps }) => ({
          exact,
          state,
          goal,
          steps,
        })),
        community: data.community,
        routes: data.routes.map((r) => r.id),
        ref: data.ref,
      },
      max,
    );
  if (data.candidates) facts.formats = data.candidates.map((x) => x.format);
  if (data.first) facts.artifact = data.first;
  if (value?.observed?.image) {
    const { format, architecture, entry } = value.observed.image;
    Object.assign(facts, { format, architecture, entry });
  }
  if (mode === "overview") return excerpt({ ...meta, facts, sizes }, max);
  if (mode === "summary")
    return excerpt(
      {
        ...meta,
        facts,
        sizes,
        knowledge: data.knowledge_suggestions,
        fields: fields.map(([k]) => k),
      },
      max,
    );
  if (mode === "outline")
    return excerpt(
      {
        ...meta,
        outline: fields.map(([k, v]) => [
          k,
          Array.isArray(v)
            ? `array(${v.length})`
            : v && typeof v === "object"
              ? Object.keys(v).slice(0, 20)
              : typeof v,
        ]),
        sample: (data.rows ?? data.entries ?? value.items)?.slice(0, 8),
      },
      max,
    );
  if (!focus) throw Error("Provide focus for focused output");
  const matches = [],
    q = focus.toLowerCase();
  let scanned = 0;
  function visit(v, key, depth) {
    if (depth > 32 || matches.length >= 50 || ++scanned > 50000) return;
    if (v && typeof v === "object") {
      for (const k of Object.keys(v)) {
        visit(v[k], key + "/" + k, depth + 1);
        if (matches.length >= 50 || scanned > 50000) break;
      }
      return;
    }
    const s = String(v),
      lower = s.toLowerCase();
    let i = lower.indexOf(q);
    if (i < 0 && key.toLowerCase().includes(q))
      matches.push([key, s.slice(0, 180)]);
    while (i >= 0 && matches.length < 50) {
      matches.push([key, s.slice(Math.max(0, i - 80), i + q.length + 100), i]);
      i = lower.indexOf(q, i + q.length);
    }
  }
  visit(value, "", 0);
  const total = matches.length;
  while (
    matches.length &&
    JSON.stringify({ ...meta, matches, bounded: true, truncated: true })
      .length > max
  )
    matches.pop();
  return excerpt(
    {
      ...meta,
      matches,
      bounded: true,
      truncated: total > matches.length || total === 50 || scanned > 50000,
    },
    max,
  );
}
