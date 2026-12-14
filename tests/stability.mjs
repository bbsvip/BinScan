import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
const root =
  process.argv[2] === "worker"
    ? process.argv[3]
    : fs.mkdtempSync(path.join(os.tmpdir(), "binscan-recovery-"));
process.env.BINSCAN_HOME = path.join(root, "home");
const project = await import("../src/project.mjs");
const jobs = await import("../src/search-jobs.mjs");
const options = (key) => ({
  key,
  tool: "search_strings",
  name: "demo.dat",
  sha: "a".repeat(64),
});
if (process.argv[2] === "worker") {
  project.open(root);
  await project.run(options("crash"), async () => {
    process.send("ready");
    await new Promise(() => setInterval(() => {}, 10000));
  });
} else {
  try {
    const child = spawn(
      process.execPath,
      [fileURLToPath(import.meta.url), "worker", root],
      { stdio: ["ignore", "ignore", "inherit", "ipc"] },
    );
    const exit = once(child, "exit");
    const timer = setTimeout(() => child.kill(), 10000);
    try {
      assert.equal(
        await Promise.race([
          once(child, "message").then((x) => x[0]),
          exit.then(() => null),
        ]),
        "ready",
      );
    } finally {
      clearTimeout(timer);
      child.kill();
      await exit;
    }
    project.open(root);
    const state = (k) =>
      project.db
        .prepare(
          "SELECT state FROM jobs WHERE key=? ORDER BY rowid DESC LIMIT 1",
        )
        .get(k)?.state;
    assert.equal(state("crash"), "interrupted");
    assert.equal(
      project.db.prepare("SELECT count(*) n FROM owners").get().n,
      0,
    );
    project.db.exec(
      `CREATE TEMP TRIGGER reject_owner BEFORE INSERT ON owners BEGIN SELECT RAISE(ABORT,'owner failure'); END`,
    );
    await assert.rejects(
      project.run(options("atomic"), async () => ({})),
      /owner failure/,
    );
    project.db.exec("DROP TRIGGER reject_owner");
    assert.equal(state("atomic"), undefined);
    const untracked = `analysis/${randomUUID()}.json`;
    fs.writeFileSync(path.join(project.project.folder, untracked), "{}");
    assert.equal(
      project.readResult(untracked),
      undefined,
      "untracked result must not be trusted",
    );
    const persisted = await project.run(options("cache"), async () => ({
      value: "valid",
    }));
    const file = path.join(project.project.folder, persisted.ref);
    fs.writeFileSync(file, '{"value":"other"}');
    assert.equal(project.readResult(persisted.ref), undefined);
    const fresh = await project.run(options("cache"), async () => ({
      value: "rebuilt",
    }));
    assert.equal(fresh.reused, false);
    assert.equal(
      (
        await project.run(options("cache"), async () =>
          assert.fail("unnecessary rebuild"),
        )
      ).ref,
      fresh.ref,
    );
    let started = 0,
      finished = 0;
    const task = async (signal) => {
      started++;
      await new Promise((resolve) =>
        signal.addEventListener("abort", resolve, { once: true }),
      );
      await new Promise((resolve) => setImmediate(resolve));
      finished++;
      return { value: "should not save" };
    };
    const a = jobs.background(options("running"), task);
    assert.equal(jobs.background(options("running"), task).job_id, a.job_id);
    jobs.background({ ...options("second"), tool: "search_code" }, task);
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(started, 2);
    await jobs.drain();
    assert.equal(finished, 2);
    assert.equal(jobs.busy(), null);
    for (const id of ["running", "second"])
      assert.equal(state(id), "cancelled");
    assert.equal(
      project.db.prepare("SELECT count(*) n FROM owners").get().n,
      0,
    );
    jobs.background(options("not-started"), task);
    await jobs.drain();
    assert.equal(started, 2);
    project.close();
    project.open(root);
    assert.equal(state("running"), "cancelled");
    assert.equal(project.readResult(fresh.ref).value, "rebuilt");
    console.log(
      "PASS abrupt exit, integrity, cache repair, two-lane cancellation and restart",
    );
  } finally {
    project.close();
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 4 });
  }
}
