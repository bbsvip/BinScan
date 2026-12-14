import Zip from "adm-zip";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import assert from "node:assert/strict";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
const root = fs.mkdtempSync(
  path.join(process.env.BINSCAN_TEST_ROOT || os.tmpdir(), "binscan-core-"),
);
const c = new Client({ name: "fixture", version: "1" });
async function call(name, args = {}, error = false) {
  const r = await c.callTool({ name, arguments: args });
  const text = r.content[0]?.text;
  assert.equal(!!r.isError, error, text?.slice(0, 160));
  return error ? text : JSON.parse(text);
}
try {
  await c.connect(
    new StdioClientTransport({
      command: process.execPath,
      args: ["scripts/binscan.mjs", "serve"],
      env: { BINSCAN_HOME: path.join(root, "data") },
    }),
  );
  assert.equal(
    c.getServerVersion().version,
    JSON.parse(fs.readFileSync("package.json", "utf8")).version,
  );
  const p = await call("project", { root });
  assert.equal(path.basename(p.folder), ".binscan");
  const name = "demo.ppm",
    file = path.join(p.inputs, name);
  const bytes = Buffer.concat([
    Buffer.from("P6\n2 1\n255\n"),
    Buffer.from([1, 2, 3, 4, 5, 6]),
  ]);
  fs.writeFileSync(file, bytes);
  const a = await call("triage", { name });
  assert.equal((await call("triage", { name })).ref, a.ref);
  const { tools } = await c.listTools();
  const names = tools.map((t) => t.name);
  const analyze = tools.find((t) => t.name === "analyze");
  assert.equal(analyze.inputSchema.properties.args.type, "object");
  assert.ok(analyze.inputSchema.required.includes("operation"));
  await call(
    "jobs",
    {
      action: "enqueue",
      tasks: Array(21).fill({ tool: "web", name: "demo.js" }),
    },
    true,
  );
  assert.equal((await call("jobs")).rows.length, 0);
  assert.ok(names.includes("binary_view"));
  assert.equal(names.length, 27);
  assert.equal(
    (await call("binary_view", { name, offset: 11, length: 3 })).hex,
    "010203",
  );
  await call("binary_view", { name: "../demo.ppm" }, true);
  await call("binary_view", { name, offset: 900 }, true);
  assert.deepEqual(fs.readFileSync(file), bytes);
  assert.equal(
    (await call("binary_view", { name, offset: bytes.length })).nextOffset,
    null,
  );
  fs.writeFileSync(
    path.join(p.inputs, "demo.js"),
    "export const add = (x,y)=>x+y;",
  );
  await call("workflow", {
    name: "demo.js",
    output_mode: "summary",
    max_chars: 2000,
  });
  const web = await call("web", { name: "demo.js" });
  assert.equal((await call("web", { name: "demo.js" })).ref, web.ref);
  await call("pattern", { name: "demo.js" });
  const report = await call("report");
  assert.ok(fs.existsSync(path.join(p.folder, report.ref)));
  const z = new Zip();
  z.addFile("items/a", Buffer.from("alpha"));
  z.addFile("items/b", Buffer.from("beta"));
  z.writeZip(path.join(p.inputs, "first.zip"));
  const first = await call("inventory", { name: "first.zip", limit: 1 });
  assert.equal(first.count, 2);
  assert.equal(first.entries.length, 1);
  assert.equal(
    (await call("inventory", { name: "first.zip", offset: 1 })).entries[0][0],
    "items/b",
  );
  z.addFile("items/b", Buffer.from("new"));
  z.writeZip(path.join(p.inputs, "second.zip"));
  const diff = await call("inventory", {
    name: "first.zip",
    compare: "second.zip",
  });
  assert.equal(diff.count, 1);
  assert.equal(diff.entries[0][0], "items/b");
  console.log(
    "PASS core: " +
      names.length +
      " tools, MCP, triage reuse, read-only byte windows and paged ZIP comparison",
  );
} finally {
  await c.close();
  fs.rmSync(root, { recursive: true, force: true, maxRetries: 4 });
}
