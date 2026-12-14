import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import os from "node:os";
export const root = fileURLToPath(new URL("../", import.meta.url));
const home =
  process.env.BINSCAN_HOME || path.join(os.homedir(), ".binscan-data");
if (!path.isAbsolute(home)) throw Error("BINSCAN_HOME must be absolute");
export const base = path.normalize(home);
export let cache;
export function setCache(id) {
  cache = path.join(base, "cache", "projects", id);
  dir("zword", "store");
  const e = cacheEnv("binscan");
  for (const k of ["TMP", "TEMP", "TMPDIR"]) process.env[k] = e[k];
}
export function dir(...parts) {
  const p = path.join(cache, ...parts);
  fs.mkdirSync(p, { recursive: true });
  return p;
}
export function cacheEnv(tool) {
  const tmp = dir(tool, "tmp"),
    home = dir(tool, "home");
  const env = {
    TEMP: tmp,
    TMP: tmp,
    TMPDIR: tmp,
    HOME: home,
    USERPROFILE: home,
    LOCALAPPDATA: dir(tool, "home", "Local"),
    APPDATA: dir(tool, "home", "Roaming"),
    XDG_CACHE_HOME: dir(tool, "cache"),
    XDG_CONFIG_HOME: dir(tool, "config"),
    XDG_DATA_HOME: dir(tool, "data"),
  };
  if (tool === "jadx")
    Object.assign(env, {
      JADX_CACHE_DIR: env.XDG_CACHE_HOME,
      JADX_CONFIG_DIR: env.XDG_CONFIG_HOME,
    });
  if (tool === "ilspy")
    Object.assign(env, {
      DOTNET_CLI_HOME: home,
      DOTNET_CLI_TELEMETRY_OPTOUT: "1",
      NUGET_PACKAGES: dir(tool, "nuget"),
      NUGET_HTTP_CACHE_PATH: dir(tool, "http"),
      DOTNET_BUNDLE_EXTRACT_BASE_DIR: dir(tool, "bundle"),
    });
  return env;
}
export function javaArgs(tool) {
  const e = cacheEnv(tool);
  return [
    `-Djava.io.tmpdir=${e.TEMP}`,
    `-Duser.home=${e.HOME}`,
    "-XX:-UsePerfData",
  ];
}
