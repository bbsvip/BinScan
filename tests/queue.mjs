import os from "node:os";
import fs from "node:fs";
import path from "node:path";
import assert from "node:assert/strict";

const root = fs.mkdtempSync(path.join(os.tmpdir(), "queue-"));
process.env.BINSCAN_HOME = path.join(root, "test-home");
const project = await import("../src/project.mjs");
const { open, close } = project;
const { installOperations } = await import("../src/operations.mjs");
const callbacks = [],
  commands = {};
installOperations(
  (name, desc, options, fn) => (commands[name] = fn),
  (fn) => {
    callbacks.push(fn);
    return Promise.resolve();
  },
  async () => {
    throw Error("cancelled task must not run");
  },
);
const enqueue = () =>
  commands.jobs({
    action: "enqueue",
    tasks: [{ tool: "web", name: "demo.js" }],
  });
try {
  open(root);
  const first = enqueue();
  assert.equal(
    commands.jobs({ action: "cancel", batch: first.batch }).rows[0].state,
    "cancelled",
  );
  await new Promise((resolve) => setImmediate(resolve));
  await callbacks.shift()();
  assert.equal(
    commands.jobs({ batch: first.batch }).rows[0].state,
    "cancelled",
  );
  const second = enqueue();
  close();
  open(root);
  assert.equal(
    commands.jobs({ batch: second.batch }).rows[0].state,
    "interrupted",
  );
  await new Promise((resolve) => setImmediate(resolve));
  await callbacks.shift()();
  assert.equal(project.db.prepare("SELECT count(*) n FROM jobs").get().n, 0);
  console.log("PASS cancel and interrupt without replay");
} finally {
  close();
  fs.rmSync(root, { recursive: true, force: true });
}
