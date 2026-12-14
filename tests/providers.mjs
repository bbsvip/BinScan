// Opt-in, local integration suite. Supply only your own non-sensitive fixtures.
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import assert from "node:assert/strict";
const dir = process.env.BINSCAN_FIXTURES;
if (!dir || !path.isAbsolute(dir) || !process.env.BINSCAN_HOME)
  throw Error(
    "Set absolute BINSCAN_FIXTURES and a configured BINSCAN_HOME for the optional suite",
  );
const root = fs.mkdtempSync(path.join(os.tmpdir(), "binscan-providers-"));
const client = new Client({ name: "provider-test", version: "1" });
async function call(name, args = {}) {
  const r = await client.callTool({ name, arguments: args }, undefined, {
    timeout: 220000,
  });
  if (r.isError) throw Error(name + ": " + r.content[0].text.slice(0, 300));
  return JSON.parse(r.content[0].text);
}
const jadx = (operation, args = {}) =>
  call("analyze", { engine: "jadx", operation, args });
async function finish(response) {
  if (!response.job_id) return;
  for (let i = 0; i < 600; i++) {
    const r = await call("jobs", { job_id: response.job_id });
    if (r.state === "done") {
      assert.ok(r.result_ref);
      return;
    }
    if (r.state !== "running") throw Error(r.error || r.state);
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw Error("Job deadline exceeded");
}
try {
  await client.connect(
    new StdioClientTransport({
      command: process.execPath,
      args: ["scripts/binscan.mjs", "serve"],
      env: {
        BINSCAN_HOME: process.env.BINSCAN_HOME,
        BINSCAN_WORKFLOW_HOME: path.join(root, "votes"),
        BINSCAN_JADX_JOB_THRESHOLD: "1",
      },
    }),
  );
  const p = await call("project", { root });
  for (const name of ["demo.apk", "demo.dll", "demo.exe"])
    fs.copyFileSync(
      path.join(dir, name),
      path.join(p.inputs, name),
      fs.constants.COPYFILE_EXCL,
    );
  const dotnet = await call("dotnet", { name: "demo.dll" });
  assert.match(dotnet.text, /Class /);
  console.log("PASS ILSpy");
  const resources = await call("android", { name: "demo.apk" });
  assert.ok(fs.existsSync(path.join(p.folder, resources.manifest)));
  console.log("PASS Apktool");
  const load = await jadx("load_apk", { path: "demo.apk" });
  assert.ok(load.value.class_count > 0);
  assert.equal((await jadx("status")).class_count, load.value.class_count);
  const page = await jadx("list_classes", { limit: 1 });
  assert.ok(page.value.items.length);
  const cls = page.value.items[0];
  const args = { filter: cls };
  await finish(await jadx("list_classes", args));
  assert.ok((await jadx("list_classes", args)).value.items.includes(cls));
  const query = { query: "synthetic fixture" };
  await finish(await call("search_strings", query));
  const saved = await call("search_strings", query);
  assert.ok(saved.reused && saved.fingerprint.classes > 0);
  await jadx("unload_apk");
  console.log("PASS JADX, background class index, DEX cache and unload");
  const native = await call("analyze", {
    engine: "zword",
    operation: "inspect_artifact",
    args: { path: "demo.exe" },
  });
  assert.equal(native.value.observed.image.format, "pe");
  console.log("PASS Zword");
  if (process.env.BINSCAN_TEST_GHIDRA === "1") {
    const check = await call("crosscheck", { name: "demo.exe" });
    assert.equal(check.sameBase, true);
    console.log("PASS Ghidra metadata cross-check");
  }
} finally {
  await client.close();
  fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 });
}
