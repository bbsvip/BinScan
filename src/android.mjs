import { SaxesParser } from "saxes";
import { RE2 } from "re2-wasm";

import { db, readResult } from "./project.mjs";
export function launchers(xml) {
  const parser = new SaxesParser({ xmlns: true });
  let pkg = "",
    activity,
    filter,
    enabled = true;
  const list = [];
  const attr = (n, k) =>
    Object.values(n.attributes).find(
      (a) =>
        a.local === k && a.uri === "http://schemas.android.com/apk/res/android",
    )?.value;
  const full = (n) =>
    !n
      ? undefined
      : n.startsWith(".")
        ? pkg + n
        : n.includes(".")
          ? n
          : pkg + "." + n;
  parser.on("doctype", () => {
    throw Error("Unexpected manifest DTD");
  });
  parser.on("opentag", (n) => {
    if (n.local === "manifest") pkg = n.attributes.package?.value ?? "";
    if (n.local === "application") enabled = attr(n, "enabled") !== "false";
    if (["activity", "activity-alias"].includes(n.local))
      activity = {
        name: full(attr(n, "name")),
        target: full(attr(n, "targetActivity")),
        enabled: enabled && attr(n, "enabled") !== "false",
        matched: false,
      };
    if (activity && n.local === "intent-filter") filter = {};
    if (
      filter &&
      n.local === "action" &&
      attr(n, "name") === "android.intent.action.MAIN"
    )
      filter.main = true;
    if (
      filter &&
      n.local === "category" &&
      attr(n, "name") === "android.intent.category.LAUNCHER"
    )
      filter.launcher = true;
  });
  parser.on("closetag", (n) => {
    if (n.local === "intent-filter") {
      if (activity && filter?.main && filter.launcher) activity.matched = true;
      filter = null;
    }
    if (["activity", "activity-alias"].includes(n.local)) {
      if (activity?.matched && activity.enabled && activity.name)
        list.push({ name: activity.name, target: activity.target });
      activity = null;
    }
  });
  parser.write(xml).close();
  return {
    launchers: list,
    source: "manifest MAIN + LAUNCHER in same intent-filter",
    runtimeVerified: false,
  };
}
export function stripMetadata(s) {
  const re = /^[ \t]*@(?:kotlin\.)?Metadata\s*\(/gm;
  let out = "",
    start = 0;
  for (let m; (m = re.exec(s));) {
    let depth = 1,
      i = re.lastIndex,
      q = "";
    for (; i < s.length && depth; i++) {
      const ch = s[i];
      if (q) {
        if (ch === "\\") i++;
        else if (ch === q) q = "";
      } else if (ch === '"' || ch === "'") q = ch;
      else if (ch === "(") depth++;
      else if (ch === ")") depth--;
    }
    if (depth) break;
    out += s.slice(start, m.index);
    start = re.lastIndex = i;
  }
  const clean = out + s.slice(start);
  // Only drop balanced generated method declarations; retain malformed input.
  const helper =
    /^[ \t]*(?:(?:public|private|protected|static|final|synthetic|bridge)\s+)+[^;{}\n]*?\b[\w$]+\$default(?:\$\w*)?\s*\([^;{}]*\)\s*\{/gm;
  out = "";
  start = 0;
  for (let m; (m = helper.exec(clean));) {
    let i = helper.lastIndex,
      depth = 1,
      quote = "";
    for (; i < clean.length && depth; i++) {
      const c = clean[i];
      if (quote) {
        if (c === "\\") i++;
        else if (c === quote) quote = "";
      } else if (c === '"' || c === "'") quote = c;
      else if (clean.startsWith("//", i)) {
        const end = clean.indexOf("\n", i);
        i = end < 0 ? clean.length : end;
      } else if (clean.startsWith("/*", i)) {
        const end = clean.indexOf("*/", i + 2);
        i = end < 0 ? clean.length : end + 1;
      } else if (c === "{") depth++;
      else if (c === "}") depth--;
    }
    if (depth) break;
    out += clean.slice(start, m.index);
    start = helper.lastIndex = i;
  }
  return out + clean.slice(start);
}
export function interfaceView(s) {
  const result = [];
  for (const line of stripMetadata(s).split(/\r?\n/)) {
    const x = line.trim();
    if (x.startsWith("@")) result.push(x);
    else if (
      !/\$default\b|^(?:if|while|for|return|throw|switch|catch)\b/.test(x) &&
      /^(?:[\w.$<>?,\[\] ]+\s+)[\w$]+\s*\([^;{}]*\)\s*(?:throws [\w., ]+)?[;{]$/.test(
        x,
      )
    )
      result.push(x.replace(/\{$/, ";"));
  }
  return result.join("\n");
}
export function sourcePage(value, max, ref, reused) {
  const body = { ref, reused, parsed: true, length: value.length };
  if (JSON.stringify({ ...body, value }).length <= max)
    return JSON.stringify({ ...body, value });
  let low = 0,
    hi = Math.min(value.length, max);
  const page = (n) =>
    JSON.stringify({
      ...body,
      truncated: true,
      excerpt: value.slice(0, n),
      nextOffset: n,
    });
  while (low < hi) {
    const mid = Math.ceil((low + hi) / 2);
    if (page(mid).length <= max) low = mid;
    else hi = mid - 1;
  }
  return page(low);
}
export function initAndroid(local) {
  local.exec(
    `CREATE TABLE IF NOT EXISTS android_sources(scope TEXT,class TEXT,ref TEXT,PRIMARY KEY(scope,class));CREATE TABLE IF NOT EXISTS android_names(scope TEXT PRIMARY KEY,names TEXT);`,
  );
}
export function rememberSource(scope, cls, ref) {
  db.prepare("INSERT OR REPLACE INTO android_sources VALUES(?,?,?)").run(
    scope,
    cls,
    ref,
  );
}
export function strings(scope, a) {
  const re = a.regex ? new RE2(a.query, "u") : null;
  const matches = [];
  let count = 0,
    scanned = 0,
    missing = 0;
  for (const row of db
    .prepare(
      "SELECT class,ref FROM android_sources WHERE scope=? AND instr(class,?)>0 ORDER BY class",
    )
    .iterate(scope, a.filter)) {
    const s = readResult(row.ref)?.value;
    if (typeof s !== "string") {
      missing++;
      continue;
    }
    scanned++;
    let line = 0;
    for (const text of s.split(/\r?\n/)) {
      line++;
      if (/^\s*(?:\/\/|\/\*|\*)/.test(text)) continue;
      const kind = /^\s*@/.test(text)
        ? "annotation"
        : /\b(?:static|final|const)\b/.test(text)
          ? "constant"
          : "literal";
      if (a.kind !== "all" && a.kind !== kind) continue;
      for (const m of text.matchAll(/"((?:[^"\\]|\\.)*)"/g)) {
        if (
          !(re
            ? re.test(m[1])
            : a.match === "exact"
              ? m[1] === a.query
              : m[1].includes(a.query))
        )
          continue;
        if (count++ >= a.offset && matches.length < a.limit)
          matches.push({ class_name: row.class, kind, line, ref: row.ref });
      }
    }
  }
  return {
    coverage:
      "Previously saved class sources only; lexical attribution, not full APK",
    match: a.regex ? "regex" : a.match,
    scanned,
    missing,
    count,
    matches,
  };
}
export async function classList(scope, a, load) {
  let names;
  const old = db
    .prepare("SELECT names FROM android_names WHERE scope=?")
    .get(scope);
  if (old && !a.refresh) names = JSON.parse(old.names);
  else {
    names = [];
    let total;
    do {
      const page = await load(names.length);
      if (
        !Array.isArray(page.items) ||
        !Number.isSafeInteger(page.total) ||
        page.total > 500000 ||
        (!page.items.length && names.length < page.total) ||
        (total !== undefined && total !== page.total)
      )
        throw Error("Incomplete class index");
      total = page.total;
      names.push(...page.items);
    } while (names.length < total);
    db.prepare("INSERT OR REPLACE INTO android_names VALUES(?,?)").run(
      scope,
      JSON.stringify(names),
    );
  }
  const { prefix, filter = "", offset = 0, limit = 200 } = a.args;
  const hits = names.filter(
    (n) =>
      (!prefix || n === prefix || n.startsWith(prefix + ".")) &&
      n.toLowerCase().includes(filter.toLowerCase()),
  );
  return {
    total: hits.length,
    offset,
    limit,
    items: hits.slice(offset, offset + limit),
    indexed: names.length,
  };
}
