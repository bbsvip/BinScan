// Local benchmark, not a speed assertion. Never reads user samples.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { hash } from "../src/project.mjs";
const dir = fs.mkdtempSync(path.join(os.tmpdir(), "binscan-bench-"));
const file = path.join(dir, "fixture.dat");
async function baseline() {
  const h = createHash("sha256");
  for await (const chunk of fs.createReadStream(file, { highWaterMark: 65536 }))
    h.update(chunk);
  return h.digest("hex");
}
try {
  fs.writeFileSync(file, "", { flag: "wx" });
  fs.truncateSync(file, 256 * 1024 ** 2);
  const reference = await baseline();
  assert.equal(await hash(file), reference);
  const samples = { baseline: [], current: [] };
  for (let i = 0; i < 7; i++) {
    const methods = [
      ["baseline", baseline],
      ["current", hash],
    ];
    if (i % 2) methods.reverse();
    for (const [name, fn] of methods) {
      const start = performance.now();
      const result = await fn(file);
      samples[name].push(+(performance.now() - start).toFixed(1));
      assert.equal(result, reference);
    }
  }
  const median = (values) => [...values].sort((a, b) => a - b)[3];
  console.log(
    JSON.stringify({
      node: process.version,
      platform: process.platform,
      fixture: "256 MiB zero-filled, warm reads",
      unit: "ms",
      median: {
        baseline: median(samples.baseline),
        current: median(samples.current),
      },
      samples,
    }),
  );
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}
