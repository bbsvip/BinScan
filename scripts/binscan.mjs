#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { base } from "../src/cache.mjs";
const command = process.argv[2] ?? "serve";
const launch = {
  command: process.execPath,
  args: [fileURLToPath(import.meta.url), "serve"],
  env: { BINSCAN_HOME: base },
};
if (command === "serve") await import("../src/server.mjs");
else if (command === "init") {
  const dir = path.join(base, "config");
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const dest = path.join(dir, "tools.json");
  try {
    fs.copyFileSync(
      new URL("../config/tools.example.json", import.meta.url),
      dest,
      fs.constants.COPYFILE_EXCL,
    );
  } catch (e) {
    if (e.code !== "EEXIST") throw e;
  }
  console.log("Provider configuration (existing file preserved):", dest);
  console.log(
    "Merge this entry into your MCP client, do not overwrite unrelated settings:",
  );
  console.log(JSON.stringify({ mcpServers: { binscan: launch } }, null, 2));
} else if (command === "doctor") {
  const { doctor } = await import("../src/health.mjs");
  const mode = process.argv[3] ?? "quick";
  if (!["quick", "standard", "full"].includes(mode))
    throw Error("Expected quick, standard or full");
  const result = await doctor({ mode });
  console.log(JSON.stringify(result, null, 2));
  if (!result.ok) process.exitCode = 1;
} else if (command === "--version")
  console.log(
    JSON.parse(fs.readFileSync(new URL("../package.json", import.meta.url)))
      .version,
  );
else {
  console.log(
    "binscan init | doctor [quick|standard|full] | serve | --version",
  );
  if (!["--help", "-h"].includes(command)) process.exitCode = 2;
}
