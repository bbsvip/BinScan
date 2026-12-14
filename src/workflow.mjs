import { dexStrings, matcher } from "./dex-strings.mjs";
import {
  background,
  busy,
  clearTasks,
  cached,
  recent,
} from "./search-jobs.mjs";
import {
  classList,
  rememberSource,
  strings,
  launchers,
  stripMetadata,
  interfaceView,
} from "./android.mjs";
import { resolveMember } from "./splits.mjs";
import { capture } from "./patterns.mjs";
import fs from "node:fs";
import path from "node:path";
import { z } from "zod";
import {
  db,
  project,
  inputs,
  open,
  close,
  hash,
  digest,
  run,
  search,
  edge,
  readResult,
} from "./project.mjs";

import { packages, android, device, crosscheck } from "./extras.mjs";
let active,
  loaded,
  queue = Promise.resolve();
import { inventory, fingerprint } from "./registry.mjs";
export function resetJadx() {
  loaded = null;
}
export function serial(fn) {
  const p = queue.then(fn);
  queue = p.catch(() => {});
  return p;
}
export function extras(register, shutdown, file, offset, limit, analyze) {
  register(
    "project",
    "Open an existing trusted absolute project directory; use no arguments for current project and recent jobs.",
    { root: z.string().optional(), check: z.boolean().default(false) },
    async (a) => {
      if (a.root && path.resolve(a.root) !== project?.root) {
        clearTasks();
        await shutdown();
        active = loaded = null;
        close();
        open(a.root);
      }
      if (!project) throw Error("Provide project root");
      return {
        ...project,
        ...(a.check
          ? {
              diagnostics: {
                database: db.prepare("PRAGMA quick_check(1)").get(),
                files: Object.fromEntries(
                  Object.entries(inventory()).map(([id, item]) => [
                    id,
                    item.available,
                  ]),
                ),
                jobs: db
                  .prepare(
                    "SELECT state,count(*) AS count FROM jobs GROUP BY state",
                  )
                  .all(),
                pending: db
                  .prepare(
                    "SELECT state,count(*) AS count FROM queue GROUP BY state",
                  )
                  .all(),
              },
            }
          : {}),
        history: db
          .prepare(
            "SELECT id,tool,artifact,state,created,result FROM jobs ORDER BY rowid DESC LIMIT 20",
          )
          .all(),
      };
    },
  );
  register(
    "package_info",
    "Read ASAR metadata, PyInstaller archive index or Nuitka build indicators. No unpacking or execution.",
    {
      name: z.string(),
      member: z.string().optional(),
      query: z.string().default(""),
      offset,
      limit,
    },
    (a) => packages(file(a.name), a),
  );
  register(
    "crosscheck",
    "Optional native metadata check only: compare Zword with Ghidra image base and entry points.",
    { name: z.string() },
    async (a) => {
      const r = await dispatch(
        "analyze",
        {
          engine: "zword",
          operation: "inspect_artifact",
          args: { path: a.name },
          refresh: a.refresh,
        },
        analyze,
        file,
        analyze,
      );
      return crosscheck(file(a.name), r.value);
    },
  );
  register(
    "android",
    "Decode manifest and resources using Apktool into .binscan/android. No source execution.",
    { name: z.string() },
    (a) => android(file(a.name)),
  );
  register(
    "evidence",
    "Record a sourced relation. No credentials or sensitive payloads.",
    {
      subject: z.string().min(1),
      relation: z.string().min(1),
      object: z.string().min(1),
      source: z.string().min(1),
      kind: z.enum([
        "OBSERVED",
        "INFERRED",
        "CORROBORATED",
        "RUNTIME_VERIFIED",
        "CONFLICT",
        "UNKNOWN",
      ]),
    },
    edge,
  );
  register(
    "compare",
    "Compare two saved result references, reporting changed JSON fields. No provider calls.",
    { before: z.string(), after: z.string(), offset, limit },
    (a) => {
      const x = readResult(a.before),
        y = readResult(a.after);
      if (!x || !y) throw Error("Missing result");
      let count = 0;
      const rows = [];
      function visit(left, right, key, depth) {
        if (left === right) return;
        if (
          depth < 40 &&
          left &&
          right &&
          typeof left === "object" &&
          typeof right === "object" &&
          Array.isArray(left) === Array.isArray(right)
        ) {
          for (const k of new Set([
            ...Object.keys(left),
            ...Object.keys(right),
          ]))
            visit(
              Object.hasOwn(left, k) ? left[k] : undefined,
              Object.hasOwn(right, k) ? right[k] : undefined,
              key + "/" + k.replaceAll("~", "~0").replaceAll("/", "~1"),
              depth + 1,
            );
          return;
        }
        if (count++ >= a.offset && rows.length < a.limit)
          rows.push({
            key,
            before: JSON.stringify(left)?.slice(0, 250),
            after: JSON.stringify(right)?.slice(0, 250),
          });
      }
      visit(x, y, "", 0);
      return { count, rows };
    },
  );
  register(
    "search",
    "Search saved results and evidence, or graph edges across languages.",
    {
      query: z.string().min(1).max(300),
      graph: z.boolean().default(false),
      limit,
      offset,
    },
    search,
  );
  register(
    "result",
    "Read a saved result page without starting any provider.",
    {
      ref: z.string(),
      offset,
      limit: z.number().int().min(1).max(8000).default(2500),
      strip_metadata: z.boolean().default(false),
      interface: z.boolean().default(false),
    },
    (a) => {
      const data = readResult(a.ref);
      let s =
        typeof data?.value === "string" ? data.value : JSON.stringify(data);
      if (typeof data?.value === "string") {
        if (a.interface) s = interfaceView(s);
        else if (a.strip_metadata) s = stripMetadata(s);
      }
      if (!s) throw Error("Missing result");
      const text = s.slice(a.offset, a.offset + a.limit);
      return {
        length: s.length,
        text,
        nextOffset:
          a.offset + text.length < s.length ? a.offset + text.length : null,
      };
    },
  );
  register(
    "device",
    "Status is offline. Only after explicit user approval and when static analysis is insufficient: USB count, Android test app PSS or iOS test app state. Never attach or inject.",
    {
      action: z.enum(["status", "usb", "android_memory", "ios_app"]),
      confirmed: z.boolean().default(false),
      app: z
        .string()
        .regex(/^[a-zA-Z][\w]*(?:\.[\w]+)+$/)
        .optional(),
    },
    device,
  );
}
export async function dispatch(tool, a, fn, file, analyze) {
  if (
    busy() &&
    ((tool === "project" && a.root) ||
      (a.engine === "jadx" && ["load_apk", "unload_apk"].includes(a.operation)))
  )
    return { ...busy(), submitted: false };
  if (tool === "binary_view") {
    if (!project) throw Error("Open a project first");
    return fn(a);
  }
  if (tool === "compare_index" && project) {
    const get = (ref) => {
      const r = readResult(ref)?.fingerprint;
      if (!r || r.version !== "dex-ordered-1")
        throw Error(`${ref}: expected a saved DEX search with fingerprint`);
      return r;
    };
    const left = get(a.left),
      right = get(a.right);
    return {
      left,
      right,
      classes_delta: right.classes - left.classes,
      strings_equal: left.strings === right.strings,
      annotations_equal: left.annotations === right.annotations,
    };
  }
  if (tool === "search_strings") {
    if (!active) throw Error("Select an APK first");
    const { name, sha, key: selection, count } = active,
      p = file(name);
    if ((await hash(p)) !== sha) throw Error("APK changed");
    if (a.scope === "saved") return strings(selection, a);
    const { refresh, ...query } = a,
      test = matcher(a),
      scope = digest("dex-1:" + selection),
      key = digest(JSON.stringify([scope, query]));
    const opts = { tool, name, sha, key, refresh };
    const scan = async (signal, progress) => {
      const data = await dexStrings(p, scope, a, test, signal, progress);
      if ((await hash(file(name))) !== sha) throw Error("APK changed");
      return data;
    };
    return busy("dex") ||
      count >= Number(process.env.BINSCAN_JADX_JOB_THRESHOLD ?? 2000)
      ? background(opts, scan)
      : run(opts, scan);
  }
  if (
    project &&
    (a.name?.includes("/") || a.args?.path?.includes?.("/")) &&
    (tool !== "analyze" || (a.engine === "jadx" && a.operation === "load_apk"))
  ) {
    const { local, splits } = await resolveMember(a.name ?? a.args.path, file);
    const next = a.name
      ? { ...a, name: local }
      : { ...a, args: { ...a.args, path: local } };
    const data = await dispatch(tool, next, fn, file, analyze);
    return { ...data, splits };
  }
  if (["project", "doctor", "knowledge", "providers"].includes(tool))
    return fn(a);
  if (["workflow", "pattern", "pattern_stats"].includes(tool) && project)
    return fn(a);
  if (!project) throw Error("Open a project with project({root}) first");
  const { refresh, ...params } = a;
  if (tool === "device" && a.action !== "status") {
    const data = await fn(params);
    const ref = `runtime/${Date.now()}-${a.action}.json`;
    fs.writeFileSync(
      path.join(project.folder, ref),
      JSON.stringify(
        {
          action: a.action,
          app: a.app,
          observedAt: new Date().toISOString(),
          data,
        },
        null,
        2,
      ),
      { flag: "wx" },
    );
    return { ...data, ref };
  }
  if (
    [
      "search",
      "result",
      "catalog",
      "device",
      "evidence",
      "compare",
      "jobs",
      "graph",
      "report",
    ].includes(tool)
  )
    return fn(params);
  const op = a.operation,
    engine = a.engine ?? tool,
    jadx = engine === "jadx",
    load = jadx && op === "load_apk";
  if (jadx && op === "unload_apk") {
    clearTasks();
    active = loaded = null;
    return fn(params);
  }
  if (jadx && op === "status" && active) {
    const live = loaded === active.key,
      job = busy() ?? recent()[0];
    return {
      ...job,
      job_state: job?.state,
      state: busy() ? "BUSY" : live ? "LOADED" : "SAVED",
      live,
      name: active.name,
      class_count: active.count,
      raw_class_count: active.raw,
      jobs: recent().filter((t) => ["running", "cancelling"].includes(t.state)),
    };
  }
  if (jadx && !load && op !== "status" && !active)
    throw Error("Select an APK with load_apk first");
  const name =
    a.name ?? a.args?.path ?? (jadx && op !== "status" ? active?.name : null);
  if (!name) {
    if (
      engine === "zword" &&
      /^[a-f0-9]{64}$/.test(a.args?.binary_id) &&
      /^(read_pe_|read_native_bytes|read_symbols|inspect_artifact|preview_native_entry)/.test(
        op,
      )
    ) {
      const sha = a.args.binary_id,
        key = digest(JSON.stringify(["by-id", params, fingerprint(engine)]));
      return run({ tool: op, name: sha, sha, key, refresh }, async () => {
        const r = await fn(params);
        if (r.isError) return r;
        const value = JSON.parse(r.content[0].text);
        if (value.error) throw Error("Provider error");
        return { value };
      });
    }
    return fn(params);
  }
  const sha = await hash(file(name));
  if (jadx && !load && active.sha !== sha)
    throw Error("APK changed; select again");
  const selection = load ? params : active?.params;
  const compared = a.compare ? await hash(file(a.compare)) : null;
  const key = digest(
    JSON.stringify([
      op === "get_main_activity_class" || tool === "inventory"
        ? "android-2"
        : "0.7.0",
      tool,
      params,
      sha,
      compared,
      fingerprint(engine),
      jadx ? selection : null,
    ]),
  );
  if (load) {
    clearTasks();
    active = null;
    if (refresh || loaded !== key) loaded = null;
  }
  const execute = async (signal, progress = () => {}) => {
    progress({ phase: "restoring" });
    if (jadx && !load && loaded !== active.key) {
      const init = await analyze(selection, signal);
      if (init.isError || JSON.parse(init.content[0].text).state !== "LOADED")
        throw Error("Unable to restore APK");
      loaded = active.key;
    }
    signal?.throwIfAborted();
    progress({ phase: "provider" });
    let r;
    if (jadx && op === "list_classes" && a.args.filter !== undefined) {
      const value = await classList(active.key, a, async (offset) => {
        signal?.throwIfAborted();
        progress({ phase: "indexing", scanned: offset });
        const page = await analyze(
          {
            engine: "jadx",
            operation: "list_classes",
            args: { offset, limit: 1000 },
          },
          signal,
        );
        if (page.isError) throw Error(page.content[0].text);
        return JSON.parse(page.content[0].text);
      });
      r = { value };
    } else if (jadx && op === "get_main_activity_class") {
      const manifest = await analyze({
        engine: "jadx",
        operation: "get_android_manifest",
        args: { max_bytes: 4194304 },
      });
      if (manifest.isError) throw Error(manifest.content[0].text);
      r = { value: launchers(manifest.content[0].text) };
    } else if (tool === "inventory")
      r = await fn(params, { sha, compared, refresh });
    else r = await fn(tool === "crosscheck" ? a : params, signal, progress);
    signal?.throwIfAborted();

    if (
      (await hash(file(name))) !== sha ||
      (a.compare && (await hash(file(a.compare))) !== compared)
    )
      throw Error("Input changed during analysis");
    if (r.content && !r.isError) {
      const text = r.content.map((x) => x.text).join("\n");
      let value;
      try {
        value = JSON.parse(text);
      } catch {
        value = text;
      }
      if (!text || value?.error) throw Error("No successful provider response");
      if (load) {
        if (value.state !== "LOADED")
          throw Error("JADX did not confirm APK load");
        loaded = key;
      }
      return { value };
    }
    return r;
  };
  if (
    tool === "analyze" &&
    !jadx &&
    ![
      "inspect_artifact",
      "preview_native_entry",
      "preview_native_function",
      "preview_native_functions",
      "decompile_at",
    ].includes(op)
  )
    return fn(params);
  if (
    jadx &&
    op === "list_classes" &&
    a.args.filter !== undefined &&
    !refresh &&
    db.prepare("SELECT 1 FROM android_names WHERE scope=?").get(active.key)
  ) {
    return run({ tool: op, name, sha, key, refresh }, async () => ({
      value: await classList(active.key, a, () => {
        throw Error("Missing class index");
      }),
    }));
  }
  const slow =
    jadx &&
    (["search_classes_by_keyword", "search_code"].includes(op) ||
      (op === "list_classes" && a.args.filter !== undefined));
  if (
    slow &&
    (busy("jadx") ||
      active.count >= Number(process.env.BINSCAN_JADX_JOB_THRESHOLD ?? 2000))
  )
    return background(
      { tool: op, name, sha, key, refresh, total: active.count },
      execute,
    );
  if (jadx && busy("jadx")) {
    const hit = !refresh && cached(key);
    if (hit) return hit;
    if (
      ![
        "list_classes",
        "get_fields_of_class",
        "get_class_summary",
        "get_app_info",
      ].includes(op) ||
      loaded !== active.key
    )
      return { ...busy("jadx"), submitted: false };
  }
  const result = await run(
    { tool: op ?? tool, name, sha, key, refresh },
    execute,
  );
  try {
    const summary = capture(op ?? tool, sha, file(name), result);
    if (summary) result.patterns = summary;
  } catch (e) {
    result.patternWarning =
      "Pattern capture failed: " + e.message.slice(0, 120);
  }
  if (load) {
    active = {
      name,
      sha,
      key,
      params,
      count: result.value?.class_count ?? Infinity,
      raw: result.value?.raw_class_count,
    };
    return {
      ...result,
      live: loaded === key,
      splits: { attached: [name], unattached: null, merged: false },
    };
  }
  if (
    jadx &&
    op === "get_class_source" &&
    typeof result.value === "string" &&
    !a.args.max_bytes
  )
    rememberSource(active.key, a.args.class_name, result.ref);
  return result;
}
