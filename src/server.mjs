import Ajv from "ajv";
import { sourcePage, stripMetadata, interfaceView } from "./android.mjs";
import { archiveName, splitInfo } from "./splits.mjs";
const validator = new Ajv({ strict: false, validateFormats: false });
import { installPatterns } from "./patterns.mjs";
import { drain } from "./search-jobs.mjs";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { z } from "zod";
import { fileURLToPath } from "node:url";
import path from "node:path";
import fs from "node:fs";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { parse } from "@babel/parser";
import { triage } from "./triage.mjs";
import { cacheEnv, dir, javaArgs } from "./cache.mjs";
import { inputs, close } from "./project.mjs";
import { extras, dispatch, serial, resetJadx } from "./workflow.mjs";
import { executable } from "./registry.mjs";
import { guidance, suggestions } from "./guidance.mjs";
import { views, view } from "./views.mjs";
const root = fileURLToPath(new URL("../", import.meta.url));

const version = {
    name: "binscan",
    version: JSON.parse(
      fs.readFileSync(path.join(root, "package.json"), "utf8"),
    ).version,
  },
  server = new McpServer(version);
const providers = () => ({
  zword: () => [
    executable("zword"),
    [
      "--no-local-session",
      "--store",
      dir("zword", "store"),
      "--import-root",
      inputs,
    ],
  ],
  jadx: () => [
    executable("java"),
    [...javaArgs("jadx"), "-jar", executable("jadx")],
  ],
});
const sessions = new Map(),
  handlers = new Map();
import { installOperations } from "./operations.mjs";
register(
  "triage",
  "Suggested first look at a staged file. Static format evidence and optional tool routes only; never restricts other tools.",
  { name: z.string() },
  (a) => triage(file(a.name)),
);
// Only static inspection and analysis-store operations. No shell, patches, debugger or target execution.
const allowed =
  /^(?:read_\w+|find_\w+|search_\w+|preview_\w+|inspect_\w+|decompile(?:_\w+)?|prepare_\w+|run_(?:\w+_)?sweep_slice|\w+_sweep_progress|sweep_progress|sweep_job_status|start_sweep|cancel_sweep|list_\w+|build_(?:reference|string)_index|metadata|analyze_function|callers|callees|caller_args|diff_binaries|function_at|function_coverage|instructions_at|xrefs|value_origin|value_uses|import_artifact|materialize_member|materialize_slice|android_resources|android_jni_binding|render_android_jni|preparation_status|session_info|types|status|load_apk|unload_apk|get_\w+|resolve_class)$/;
async function provider(id) {
  if (!sessions.has(id)) {
    const pending = (async () => {
      const [command, args] = providers()[id](),
        client = new Client(version);
      try {
        await client.connect(
          new StdioClientTransport({
            command,
            args,
            cwd: root,
            env: cacheEnv(id),
            stderr: "ignore",
          }),
        );
        const tools = new Map();
        let cursor;
        do {
          const page = await client.listTools({ cursor });
          for (const t of page.tools)
            if (allowed.test(t.name)) tools.set(t.name, t);
          cursor = page.nextCursor;
        } while (cursor);
        client.onclose = () => {
          sessions.delete(id);
          if (id === "jadx") resetJadx();
        };
        return { client, tools };
      } catch (e) {
        await client.close();
        throw e;
      }
    })();
    sessions.set(id, pending);
    pending.catch(() => sessions.delete(id));
  }
  return sessions.get(id);
}
function file(name) {
  if (
    typeof name !== "string" ||
    !name ||
    /[\\/:\x00-\x1f]/.test(name) ||
    name.startsWith("-")
  )
    throw Error("Use a filename directly inside " + inputs);
  const candidate = path.join(inputs, name);
  if (fs.lstatSync(candidate).isSymbolicLink())
    throw Error("Linked input refused");
  const p = fs.realpathSync(candidate);
  if (path.dirname(p) !== inputs || !fs.statSync(p).isFile())
    throw Error("Outside inputs");
  return p;
}
const engine = z.enum(["zword", "jadx"]),
  offset = z.number().int().min(0).default(0),
  limit = z.number().int().min(1).max(100).default(30);
function register(name, description, inputSchema, fn) {
  if (
    [
      "triage",
      "analyze",
      "inventory",
      "web",
      "dotnet",
      "package_info",
      "android",
      "crosscheck",
    ].includes(name)
  )
    inputSchema.refresh = z.boolean().default(false);
  handlers.set(name, (raw) =>
    dispatch(name, z.object(inputSchema).parse(raw), fn, file, analyze),
  );
  const hasViews =
    !!inputSchema.refresh ||
    ["compare", "search", "graph", "workflow", "pattern"].includes(name);
  const publicSchema = hasViews ? { ...inputSchema, ...views } : inputSchema;
  server.registerTool(name, { description, inputSchema: publicSchema }, (a) =>
    (name === "jobs" && a.job_id ? (fn) => fn() : serial)(async () => {
      try {
        const { output_mode, max_chars, focus, ...args } = a;
        if (output_mode === "focused" && !focus)
          throw Error("focused requires focus");
        if (
          output_mode === "diff" &&
          name !== "compare" &&
          !(name === "inventory" && args.compare)
        )
          throw Error("Use compare or inventory with compare for diff");
        if (output_mode === "reference" && !inputSchema.refresh)
          throw Error("Reference requires a saved file analysis");
        const source =
          name === "analyze" &&
          args.engine === "jadx" &&
          args.operation === "get_class_source";
        if (output_mode === "interface" && !source)
          throw Error("interface is for JADX get_class_source");
        if (
          max_chars < 512 &&
          name !== "catalog" &&
          args.operation !== "status"
        )
          throw Error("max_chars must be >= 512 for analysis");
        if (name === "analyze" && args.engine === "jadx")
          await validateJadx(args);
        const strip = source && args.args.strip_metadata;
        if (source) delete args.args.strip_metadata;
        let data = await dispatch(name, args, fn, file, analyze);
        if (source && typeof data.value === "string") {
          if (output_mode === "interface")
            data.value = interfaceView(data.value);
          else if (strip) data.value = stripMetadata(data.value);
          if (["full", "interface"].includes(output_mode))
            return {
              content: [
                {
                  type: "text",
                  text: sourcePage(
                    data.value,
                    max_chars,
                    data.ref,
                    data.reused,
                  ),
                },
              ],
            };
        }
        if (name === "triage") data.knowledge_suggestions = suggestions(data);
        if (data?.content) {
          if (data.isError)
            return {
              isError: true,
              content: [
                {
                  type: "text",
                  text: String(data.content[0]?.text ?? "Provider error").slice(
                    0,
                    max_chars ?? 1200,
                  ),
                },
              ],
            };
          const raw = data.content.map((x) => x.text).join("\n");
          if (output_mode === "full" && raw.length <= max_chars) return data;
          try {
            data = JSON.parse(raw);
          } catch {
            data = { text: raw };
          }
        }
        return {
          content: [
            {
              type: "text",
              text:
                name === "result"
                  ? JSON.stringify(data)
                  : view(name, data, { output_mode, max_chars, focus }),
            },
          ],
        };
      } catch (e) {
        return {
          isError: true,
          content: [{ type: "text", text: String(e.message).slice(0, 1200) }],
        };
      }
    }),
  );
}
register(
  "catalog",
  "Discover static operations by substring. Pass exact operation to get its schema. Zword: native, DEX, CIL, JVM, WASM; JADX: Android.",
  {
    max_chars: views.max_chars,
    engine,
    query: z.string().default(""),
    operation: z.string().optional(),
  },
  async (a) => {
    const { tools } = await provider(a.engine);
    const specs = a.engine === "jadx" ? jadxSpecs(tools) : tools;
    if (a.operation) {
      const t = specs.get(a.operation);
      if (!t) throw Error("Unknown operation");
      return t;
    }
    return {
      inputs,
      operations: [...specs.keys()].filter((k) => k.includes(a.query)),
      parameters:
        a.engine === "jadx"
          ? Object.fromEntries(
              [...specs]
                .filter(([k]) => k.includes(a.query))
                .map(([k, t]) => [k, Object.keys(t.inputSchema.properties)]),
            )
          : undefined,
    };
  },
);
register(
  "analyze",
  "Invoke a catalog operation. JADX load_apk path accepts a staged filename or archive.xapk/member.apk. Large searches return job_id; poll jobs then repeat. For get_class_source use args.strip_metadata or output_mode:interface.",
  {
    engine,
    operation: z.string(),
    args: z.record(z.string(), z.unknown()).default({}),
  },
  analyze,
);
function jadxSpecs(tools) {
  const specs = new Map(tools);
  for (const [op, field, type] of [
    ["list_classes", "filter", "string"],
    ["get_class_source", "strip_metadata", "boolean"],
  ]) {
    const t = structuredClone(tools.get(op));
    if (t) {
      t.inputSchema.properties[field] = { type };
      specs.set(op, t);
    }
  }
  const alias = structuredClone(tools.get("search_classes_by_keyword"));
  if (alias) {
    alias.name = "search_code";
    alias.description = "BinScan code-scope alias";
    delete alias.inputSchema.properties.search_in;
    specs.set(alias.name, alias);
  }
  return specs;
}
const checks = new Map();
async function validateJadx(a) {
  const { tools } = await provider("jadx");
  const t = jadxSpecs(tools).get(a.operation);
  if (!t) throw Error("Unknown operation; see catalog");
  const fields = Object.keys(t.inputSchema.properties);
  for (const k of Object.keys(a.args))
    if (!fields.includes(k))
      throw Error(
        `Unknown argument ${k}; expected ${t.inputSchema.required?.join("|") || fields.join("|")} (ops: ${fields.join("|")})`,
      );
  if (!checks.has(a.operation))
    checks.set(a.operation, validator.compile(t.inputSchema));
  const check = checks.get(a.operation);
  if (!check(a.args)) throw Error(validator.errorsText(check.errors));
  if (
    a.operation === "list_classes" &&
    ((a.args.offset ?? 0) < 0 ||
      (a.args.limit ?? 1) < 1 ||
      (a.args.limit ?? 1) > 10000)
  )
    throw Error("Invalid list_classes page");
}
async function analyze(a, signal, progress) {
  if (a.engine === "jadx" && a.operation === "search_code")
    a = {
      ...a,
      operation: "search_classes_by_keyword",
      args: { ...a.args, search_in: "code" },
    };
  const { client, tools } = await provider(a.engine),
    tool = tools.get(a.operation);
  if (!tool) throw Error("Not a static operation");
  const args = { ...a.args };
  for (const k of Object.keys(args)) {
    if (!Object.hasOwn(tool.inputSchema.properties, k))
      throw Error("Unknown argument " + k);
    if (k === "path")
      args.path =
        a.engine === "jadx" ? file(args.path) : path.basename(file(args.path));
    if (k === "pdb" && typeof args[k] === "string")
      throw Error("External PDB paths disabled");
  }
  signal?.throwIfAborted();
  const cancel = () => {
    if (a.engine === "jadx") {
      resetJadx();
      void client.close().catch(() => {});
    }
  };
  signal?.addEventListener("abort", cancel, { once: true });
  let r;
  try {
    r = await client.callTool(
      { name: a.operation, arguments: args },
      undefined,
      {
        signal,
        ...(signal && progress
          ? {
              onprogress: ({ progress: n, total }) =>
                progress({
                  provider_progress: n,
                  provider_total: total ?? null,
                }),
            }
          : {}),
        timeout: a.operation === "search_classes_by_keyword" ? 900000 : 180000,
      },
    );
  } catch (e) {
    signal?.throwIfAborted();
    throw e;
  } finally {
    signal?.removeEventListener("abort", cancel);
  }
  return {
    content: r.content.filter((x) => x.type === "text"),
    isError: !!r.isError,
  };
}
register(
  "inventory",
  "SHA256 and size; paged archive entries, XAPK/APKS members and hashes. Compare by name, CRC and size.",
  {
    name: z.string(),
    compare: z.string().optional(),
    query: z.string().default(""),
    offset,
    limit,
  },
  async (a, hashes) => {
    async function load(name, sha256) {
      const p = file(name),
        stat = fs.statSync(p),
        info = { name, bytes: stat.size, sha256 };
      if (!/\.(apk|jar|zip|aab|ipa|apks|xapk)$/i.test(p))
        return { info, entries: new Map() };
      if (stat.size > 512 * 1024 * 1024) throw Error("Archive exceeds 512 MiB");
      const { directory, ...metadata } = await splitInfo(
        p,
        sha256,
        hashes.refresh,
      );
      return {
        info,
        entries: new Map(directory),
        split: archiveName(name) ? metadata : {},
      };
    }
    const x = await load(a.name, hashes.sha),
      y = a.compare ? await load(a.compare, hashes.compared) : null;
    const rows = [
      ...new Set([...x.entries.keys(), ...(y?.entries.keys() ?? [])]),
    ].filter(
      (k) =>
        k.includes(a.query) &&
        (!y || String(x.entries.get(k)) !== String(y.entries.get(k))),
    );
    return {
      ...x.split,
      first: x.info,
      second: y?.info,
      count: rows.length,
      entries: rows
        .slice(a.offset, a.offset + a.limit)
        .map((k) => [k, x.entries.get(k), y?.entries.get(k)]),
    };
  },
);
register(
  "web",
  "Static JS/TS/JSX declarations, imports and exports with source positions, or source map file listing and optional source excerpt. No execution or network.",
  {
    name: z.string(),
    query: z.string().default(""),
    sourceIndex: z.number().int().nonnegative().optional(),
    offset,
    limit,
  },
  (a) => {
    const p = file(a.name);
    if (fs.statSync(p).size > 16 * 1024 * 1024) throw Error("Max 16 MiB");
    const text = fs.readFileSync(p, "utf8");
    let rows = [];
    if (p.endsWith(".map")) {
      const m = JSON.parse(text);
      if (a.sourceIndex !== undefined) {
        const s = m.sourcesContent?.[a.sourceIndex];
        if (typeof s !== "string") throw Error("No embedded source");
        return {
          source: m.sources[a.sourceIndex],
          excerpt: s.slice(a.offset, a.offset + 12000),
        };
      }
      rows = m.sources.map((s, i) => [i, s]);
    } else {
      const ast = parse(text, {
        sourceType: "unambiguous",
        plugins: /\.(?:ts|mts|cts)$/i.test(p)
          ? ["typescript"]
          : ["typescript", "jsx"],
      });
      const stack = [ast.program];
      while (stack.length) {
        const n = stack.pop();
        if (!n?.type) continue;
        if (
          /Declaration$|^(VariableDeclarator|ClassMethod|ObjectMethod|ImportExpression)$/.test(
            n.type,
          ) ||
          n.callee?.type === "Import"
        )
          rows.push([
            n.loc.start.line,
            n.loc.start.column,
            n.type,
            n.source?.value ??
              n.arguments?.[0]?.value ??
              n.id?.name ??
              n.key?.name ??
              "",
          ]);
        if (
          n.type === "CallExpression" &&
          n.callee?.name === "require" &&
          n.arguments?.[0]?.type === "StringLiteral"
        )
          rows.push([
            n.loc.start.line,
            n.loc.start.column,
            "CommonJSImport",
            n.arguments[0].value,
          ]);
        if (
          n.type === "VariableDeclarator" &&
          n.id?.name &&
          ["ArrowFunctionExpression", "FunctionExpression"].includes(
            n.init?.type,
          )
        )
          rows.push([
            n.loc.start.line,
            n.loc.start.column,
            "FunctionBinding",
            n.id.name,
          ]);
        for (const v of Object.values(n)) {
          if (Array.isArray(v)) {
            for (const x of v) if (x?.type) stack.push(x);
          } else if (v?.type) stack.push(v);
        }
      }
      rows.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
    }
    rows = rows.filter((r) => r.join(" ").includes(a.query));
    return {
      count: rows.length,
      rows: rows.slice(a.offset, a.offset + a.limit),
    };
  },
);
register(
  "dotnet",
  "List managed classes or decompile a single type to C# via ILSpy. Offset in characters.",
  {
    name: z.string(),
    type: z
      .string()
      .regex(/^[\w.+`]+$/)
      .optional(),
    offset,
  },
  async (a) => {
    const { stdout } = await promisify(execFile)(
      executable("ilspy"),
      [
        "--disable-updatecheck",
        ...(a.type ? ["-t", a.type] : ["-l", "c"]),
        file(a.name),
      ],
      {
        env: { ...process.env, ...cacheEnv("ilspy") },
        timeout: 60000,
        maxBuffer: 8388608,
        windowsHide: true,
      },
    );
    return {
      length: stdout.length,
      text: stdout.slice(a.offset, a.offset + 12000),
    };
  },
);
async function shutdown() {
  for (const s of [...sessions.values()])
    await (await s.catch(() => null))?.client.close();
  sessions.clear();
}
register(
  "search_strings",
  "Find literal or RE2 regex by class in selected APK DEX (raw names, no Kotlin metadata), or scope:saved for lexical source lines. Poll jobs by job_id.",
  {
    scope: z.enum(["dex", "saved"]).default("dex"),
    refresh: z.boolean().default(false),
    query: z.string().min(1).max(256),
    match: z.enum(["substring", "exact"]).default("substring"),
    regex: z.boolean().default(false),
    filter: z.string().default(""),
    kind: z.enum(["all", "annotation", "constant", "literal"]).default("all"),
    offset,
    limit,
  },
  () => {},
);
register(
  "compare_index",
  "Compare two saved DEX search refs by class counts and ordered string/annotation digests. No provider launch.",
  { left: z.string(), right: z.string() },
  () => {},
);
register(
  "binary_view",
  "Read a bounded byte window of a staged file without loading the whole file.",
  {
    name: z.string(),
    offset: z.number().int().nonnegative().safe().default(0),
    length: z.number().int().min(1).max(2048).default(128),
  },
  (a) => {
    const fd = fs.openSync(file(a.name), "r");
    try {
      const size = fs.fstatSync(fd).size;
      if (a.offset > size) throw Error("Offset exceeds file");
      const buf = Buffer.alloc(a.length);
      const n = fs.readSync(fd, buf, 0, buf.length, a.offset);
      return {
        size,
        offset: a.offset,
        hex: buf.subarray(0, n).toString("hex"),
        nextOffset: a.offset + n < size ? a.offset + n : null,
      };
    } finally {
      fs.closeSync(fd);
    }
  },
);

extras(register, shutdown, file, offset, limit, analyze);
installPatterns(register, (tool, args) => handlers.get(tool)(args));
guidance(register, (tool, args) => handlers.get(tool)(args));
installOperations(register, serial, (tool, args) => handlers.get(tool)(args));
server.server.onclose = () =>
  serial(async () => {
    await drain();
    try {
      await shutdown();
    } finally {
      close();
    }
  });
await server.connect(new StdioServerTransport());
