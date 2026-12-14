import os from "node:os";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import assert from "node:assert/strict";
import path from "node:path";
import fs from "node:fs";
import { detect } from "../src/detectors.mjs";
for (const [tool, data, expected] of [
  [
    "list_classes",
    {
      value: {
        items: [
          "okhttp3.Request",
          "androidx.core.View",
          "kotlinx.coroutines.Job",
        ],
      },
    },
    ["okhttp", "androidx", "kotlin-coroutines"],
  ],
  ["dotnet", { text: "Class Example.<Run>d__12" }, ["dotnet-async"]],
  ["inventory", { entries: [["lib/x/libflutter.so"]] }, ["flutter"]],
])
  assert.deepEqual(
    detect(tool, data).items.map((i) => i.label),
    expected,
  );
const root = fs.mkdtempSync(path.join(os.tmpdir(), "pattern-")),
  shared = path.join(root, "shared");
let c;
async function start() {
  c = new Client({ name: "test-patterns", version: "1" });
  await c.connect(
    new StdioClientTransport({
      command: process.execPath,
      args: ["src/server.mjs"],
      env: {
        BINSCAN_HOME: path.join(root, "test-home"),
        BINSCAN_WORKFLOW_HOME: shared,
      },
    }),
  );
}
async function call(name, args = {}, fail = false) {
  const r = await c.callTool({ name, arguments: args });
  const t = r.content[0].text;
  assert.equal(Boolean(r.isError), fail, t.slice(0, 150));
  if (!fail) return JSON.parse(t);
}
const name = "secret-file.js";
async function select(id) {
  const p = path.join(root, id);
  fs.mkdirSync(p, { recursive: true });
  const project = await call("project", { root: p });
  return path.join(project.inputs, name);
}
const scan = () => call("pattern", { name });
const note = "private confirmation";
try {
  await start();
  const p = await select("one");
  fs.writeFileSync(
    p,
    `import React from 'react';function privateFunc(values){let total=0;for(const x of values){total+=x}return total/values.length}`,
  );
  const tri = await call("triage", { name });
  assert.ok(tri.patterns.count >= 2);
  const a = await scan();
  const page = await call("pattern", {
    name,
    offset: 1,
    limit: 1,
    similar: true,
  });
  assert.equal(page.count, a.count);
  assert.deepEqual(
    page.items.map((x) => x.id),
    [a.items[1].id],
  );
  const end = await call("pattern", { name, offset: a.count, limit: 1 });
  assert.equal(end.count, a.count);
  assert.deepEqual(end.items, []);
  assert.ok(a.items.some((x) => x.label === "react"));
  const m = a.items.find((x) => x.label === "arithmetic_mean");
  assert.ok(m);
  await call("pattern", { name, action: "verify", id: m.id }, true);
  await call("pattern", { name, action: "verify", id: m.id, note });
  await scan();
  await c.close();
  await start();
  await select("one");
  assert.equal(
    (await scan()).items.find((x) => x.id === m.id).state,
    "verified_local",
  );
  const q = await select("two");
  fs.writeFileSync(
    q,
    `function f(a){let b=0;for(const i of a)b+=i;return b/a.length}`.replace(
      ")b+=i;",
      "){b+=i;}",
    ),
  );
  const b = await scan(),
    match = b.items.find((x) => x.label === "arithmetic_mean");
  assert.equal(match.community.verified, 1);
  assert.notEqual(match.state, "verified_local");
  assert.equal(match.fingerprint, m.fingerprint);
  await call("pattern", { name, action: "verify", id: match.id, note });
  const third = await select("three");
  fs.writeFileSync(
    third,
    "function renamed(seq){let sum=0;for(const elem of seq){sum=sum+elem}return sum/seq.length}",
  );
  assert.equal((await scan()).items[0].community.consensus, "arithmetic_mean");
  await select("two");
  fs.writeFileSync(q, fs.readFileSync(q, "utf8").replace("+=", "-="));
  const different = await scan();
  assert.ok(
    !different.items.some(
      (x) => x.label === "arithmetic_mean" || x.fingerprint === m.fingerprint,
    ),
  );
  await call("pattern", { name, action: "verify", id: match.id, note }, true);
  await select("one");
  await call("pattern", {
    name,
    action: "reject",
    id: m.id,
    note: "incorrect",
  });
  assert.equal(
    (await scan()).items.find((x) => x.id === m.id).state,
    "rejected",
  );
  assert.ok((await call("pattern_stats", {})).local.rejected > 0);
  await select("three");
  assert.equal((await scan()).items[0].community.consensus, null);
  const similar = await call("pattern", { name, similar: true });
  assert.ok(Array.isArray(similar.items[0].similar));
  await c.close();
  const bytes = fs.readFileSync(path.join(shared, "patterns.db"));
  for (const s of [name, root, note, "privateFunc", "values.length"])
    assert.ok(!bytes.includes(Buffer.from(s)));
  console.log(
    "PASS automatic patterns, alpha rename, different operator, vote isolation, restart, rejection, private notes",
  );
} finally {
  await c?.close();
  fs.rmSync(root, { force: true, recursive: true, maxRetries: 3 });
}
