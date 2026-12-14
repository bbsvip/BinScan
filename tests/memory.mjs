import os from "node:os";
import Zip from "adm-zip";
import { DatabaseSync } from "node:sqlite";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import fs from "node:fs";
import path from "node:path";
import assert from "node:assert/strict";
const root = fs.mkdtempSync(path.join(os.tmpdir(), "learning-")),
  shared = path.join(root, "shared");
let c;
async function start() {
  c = new Client({ name: "learning-test", version: "1" });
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
  const s = r.content[0].text;
  assert.equal(!!r.isError, fail, s.slice(0, 180));
  if (!fail) return JSON.parse(s);
}
const name = "private-example.js",
  note = "PRIVATE_NOTE_TEST";
async function select(id) {
  const dir = path.join(root, id);
  fs.mkdirSync(dir, { recursive: true });
  const p = await call("project", { root: dir });
  const f = path.join(p.inputs, name);
  if (!fs.existsSync(f)) fs.writeFileSync(f, "export const example=1");
  return p;
}
try {
  await start();
  const p = await select("first");
  await call("workflow", { name });
  const result = await call("web", { name });
  await call("web", { name });
  const observed = await call("workflow", { name });
  assert.equal(observed.local[0].state, "observed");
  assert.deepEqual(observed.local[0].steps, ["web"]);
  await call("workflow", {
    name,
    action: "save",
    refs: [result.ref],
    note,
    goal: "structure",
    state: "verified",
    tags: ["source-map"],
  });
  await call(
    "workflow",
    {
      name,
      action: "save",
      refs: ["analysis/invalid.json"],
      state: "verified",
    },
    true,
  );
  await c.close();
  const legacy = new DatabaseSync(path.join(p.folder, "knowledge.db"));
  legacy.exec("DELETE FROM workflows WHERE manual=0");
  legacy.close();
  await start();
  assert.equal((await select("first")).learnedOnOpen, 1);
  const same = await call("workflow", { name, goal: "structure" });
  assert.equal(same.local[0].note, note);
  assert.equal(same.local[0].state, "verified");
  const other = await select("second");
  const b = await call("workflow", { name, goal: "structure" });
  assert.equal(b.local.length, 0);
  assert.equal(b.community[0].verified, 1);
  assert.equal(b.community[0].projects, 1);
  assert.ok(!JSON.stringify(b).includes(note));
  const zip = new Zip();
  zip.addFile("AndroidManifest.xml", Buffer.from("<manifest/>"));
  zip.addFile("classes.dex", Buffer.from("dex\n035\0"));
  zip.writeZip(path.join(other.inputs, "example.apk"));
  assert.equal(
    (await call("workflow", { name: "example.apk" })).community.length,
    0,
  );
  const g = await call("knowledge", { id: "web.bundle" });
  assert.equal(g.community[0].projects, 1);
  await select("first");
  await call("workflow", { name, action: "reject", goal: "structure" });
  await select("second");
  assert.equal(
    (await call("workflow", { name, goal: "structure" })).community.length,
    0,
  );
  await select("first");
  fs.writeFileSync(path.join(p.inputs, name), "export const example=2");
  await call(
    "workflow",
    { name, action: "save", refs: [result.ref], state: "verified" },
    true,
  );
  assert.ok(!(await call("workflow", { name })).local.some((x) => x.exact));
  await c.close();
  for (const f of fs.readdirSync(shared)) {
    const s = fs.readFileSync(path.join(shared, f));
    for (const forbidden of [name, note, root, result.ref])
      assert.equal(s.includes(Buffer.from(forbidden)), false);
  }
  console.log(
    "PASS workflow persistence, evidence, isolation, rejection, deduplication, privacy and file types",
  );
} finally {
  await c?.close();
  fs.rmSync(root, { recursive: true, force: true, maxRetries: 3 });
}
