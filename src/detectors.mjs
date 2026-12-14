import { parse } from "@babel/parser";
import { createHash } from "node:crypto";
export const version = "shape-1";
export const digest = (x) =>
  createHash("sha256").update(JSON.stringify(x)).digest("hex");
const libraries = [
  "react",
  "react-dom",
  "vue",
  "svelte",
  "next",
  "lodash",
  "axios",
  "rxjs",
  "express",
  "electron",
  "@angular/core",
  "preact",
  "jquery",
  "redux",
  "typescript",
  "webpack",
  "vite",
];
const classRules = [
  ["androidx", /^androidx\./],
  ["okhttp", /^okhttp3\./],
  ["retrofit", /^retrofit2\./],
  ["kotlin", /^kotlin\./],
  ["kotlin-coroutines", /^kotlinx\.coroutines\./],
  ["gson", /^com\.google\.gson\./],
  ["react-native", /^com\.facebook\.react\./],
  ["flutter", /^io\.flutter\./],
  ["newtonsoft-json", /^Newtonsoft\.Json\./],
  ["winforms", /^System\.Windows\.Forms\./],
  ["dotnet-async", /<[^>]+>d__\d+/],
  ["dotnet-closure", /<>c__DisplayClass/],
];
const archiveRules = [
  ["flutter", /^(?:assets\/flutter_assets\/|lib\/[^/]+\/libflutter\.so$)/],
  [
    "react-native",
    /^(?:assets\/index\.android\.bundle|lib\/[^/]+\/libreactnative\.so)$/,
  ],
  ["unity", /^lib\/[^/]+\/libunity\.so$/],
  ["kotlin", /\.kotlin_module$/],
  ["androidx", /^META-INF\/androidx\./],
  ["protobuf", /\.proto$/],
  ["source-map", /\.map$/],
];
const formats = [
  ["pyinstaller", /PyInstaller/i],
  ["nuitka", /Nuitka/i],
  ["electron-asar", /ASAR/i],
  ["source-map", /Source map/i],
  ["managed-pe", /PE managed/i],
];
export const labels = [
  ...new Set([
    ...libraries,
    ...[...classRules, ...archiveRules, ...formats].map(([k]) => k),
    "kotlin-default-helper",
    "kotlin-continuation",
    "webpack-runtime",
    "json-parse",
    "json-serialize",
    "async-function",
    "arithmetic_mean",
    "sum",
    "function-shape",
    "linear_search",
    "filter",
    "mapping",
    "sort",
    "state_machine",
    "retry",
    "iterator",
    "other",
  ]),
];
const isFn = (n) =>
  [
    "FunctionDeclaration",
    "FunctionExpression",
    "ArrowFunctionExpression",
    "ObjectMethod",
    "ClassMethod",
  ].includes(n?.type);
// Only declare the narrow zero-initialized for-of accumulator form. No claim about runtime types.
function accumulator(n) {
  const body = n.body?.body;
  if (!Array.isArray(body) || body.length !== 3) return;
  const [init, loop, ret] = body;
  const d = init.declarations?.[0],
    total = d?.id?.name,
    source = loop.right?.name,
    x = loop.left?.declarations?.[0]?.id?.name;
  if (
    !total ||
    !x ||
    !source ||
    new Set([total, source, x]).size !== 3 ||
    init.declarations.length !== 1 ||
    d.init?.type !== "NumericLiteral" ||
    d.init.value !== 0 ||
    loop.type !== "ForOfStatement" ||
    loop.await ||
    ret.type !== "ReturnStatement"
  )
    return;
  const statements =
    loop.body.type === "BlockStatement" ? loop.body.body : [loop.body];
  if (statements.length !== 1) return;
  const op = statements[0].expression;
  if (op?.type !== "AssignmentExpression" || op.left.name !== total) return;
  if (
    !(op.operator === "+=" && op.right.name === x) &&
    !(
      op.operator === "=" &&
      op.right.operator === "+" &&
      op.right.left?.name === total &&
      op.right.right?.name === x
    )
  )
    return;
  const end = ret.argument;
  if (end?.name === total) return "sum";
  if (
    end?.type === "BinaryExpression" &&
    end.operator === "/" &&
    end.left.name === total &&
    end.right.type === "MemberExpression" &&
    !end.right.computed &&
    end.right.object.name === source &&
    end.right.property.name === "length"
  )
    return "arithmetic_mean";
}
function shape(fn) {
  const tokens = [],
    names = new Map();
  let overflow = false;
  function visit(n, depth) {
    if (!n?.type || overflow) return;
    if (depth > 100 || tokens.length >= 1800) {
      overflow = true;
      return;
    }
    if (n !== fn && isFn(n)) {
      tokens.push("nested");
      return;
    }
    if (
      n.type === "AssignmentExpression" &&
      n.operator === "=" &&
      n.left.type === "Identifier" &&
      n.right.type === "BinaryExpression" &&
      n.right.operator === "+" &&
      n.right.left.type === "Identifier" &&
      n.left.name === n.right.left.name
    ) {
      visit({ ...n, operator: "+=", right: n.right.right }, depth + 1);
      return;
    }
    let token = n === fn ? "function" : n.type;
    if (n.type === "Identifier") {
      if (!names.has(n.name)) names.set(n.name, names.size);
      token += ":" + names.get(n.name);
    }
    if (n.type === "NumericLiteral" && n.value === 0) token += ":zero";
    if (n.operator) token += ":" + n.operator;
    if (n.async) token += ":async";
    if (n.generator) token += ":generator";
    if (n.computed) token += ":computed";
    tokens.push(token);
    for (const [key, v] of Object.entries(n)) {
      if (
        (n === fn && (key === "id" || key === "key")) ||
        /^(?:comments|leadingComments|innerComments|trailingComments|loc|extra|typeAnnotation|returnType)$/.test(
          key,
        )
      )
        continue;
      if (Array.isArray(v)) {
        for (const x of v) if (x?.type) visit(x, depth + 1);
      } else if (v?.type) visit(v, depth + 1);
    }
    tokens.push(")");
  }
  visit(fn, 0);
  if (overflow || tokens.length < 24) return;
  const sketch = new Set();
  for (let i = 0; i + 5 <= tokens.length; i++)
    sketch.add(digest(tokens.slice(i, i + 5)).slice(0, 12));
  return {
    fingerprint: digest([version, "js", tokens]),
    sketch: [...sketch].sort().slice(0, 64),
  };
}
export function detect(tool, data, source, filename) {
  const found = new Map(),
    notes = [];
  function emit(label, via, at = "", struct) {
    const fp = struct?.fingerprint ?? digest([version, "rule", label]);
    if (!found.has(fp) && found.size < 500)
      found.set(fp, {
        label,
        via,
        at: String(at).slice(0, 150),
        fingerprint: fp,
        sketch: struct?.sketch ?? [],
      });
  }
  const test = (rules, value, via) => {
    if (typeof value === "string")
      for (const [label, re] of rules)
        if (re.test(value)) emit(label, via, value);
  };
  if (tool === "triage") {
    for (const c of data.candidates) test(formats, c.format, "header");
  }
  if (tool === "package_info") test(formats, data.format, "package metadata");
  if (tool === "get_class_source" && typeof data.value === "string") {
    const sourceRules = [
      ["kotlin", /^\s*@(?:kotlin\.)?Metadata\s*\(/],
      ["kotlin-default-helper", /\bstatic\b[^;{}]*\$default(?:\$\w*)?\s*\(/],
      ["kotlin-continuation", /\bkotlin\.coroutines\.Continuation\b/],
      ["retrofit", /^\s*(?:import\s+|@)retrofit2\.http\./],
    ];
    const text = data.value.slice(0, 1048576);
    for (const [i, line] of text.split(/\r?\n/).entries())
      for (const [label, re] of sourceRules)
        if (re.test(line.slice(0, 2048)))
          emit(label, "JADX source marker", `line ${i + 1}`);
    if (text.length < data.value.length)
      notes.push("Source markers limited to 1 Mi characters");
  }
  if (tool === "inventory" || tool === "package_info")
    for (const row of data.entries ?? data.rows ?? [])
      test(archiveRules, row.name ?? row[0], "archive entry");
  if (tool === "list_classes" || tool === "dotnet" || tool === "android") {
    const rows =
      tool === "list_classes"
        ? data.value?.items
        : tool === "dotnet"
          ? data.text.split(/\r?\n/).map((l) => l.replace(/^Class /, ""))
          : data.components?.map((r) => r[1]);
    for (const row of rows ?? [])
      test(classRules, row, "class or manifest entry");
  }
  if (source !== undefined) {
    let ast;
    try {
      ast = parse(source, {
        sourceType: "unambiguous",
        plugins: /\.(ts|mts|cts)$/i.test(filename)
          ? ["typescript"]
          : ["typescript", "jsx"],
      });
    } catch {
      notes.push("AST unavailable; not evidence of absence");
    }
    const stack = ast ? [ast.program] : [];
    let functions = 0,
      visited = 0;
    while (stack.length) {
      const n = stack.pop();
      if (++visited > 120000 || functions >= 400) {
        notes.push("Partial AST scan: budget reached");
        break;
      }
      const line = n.loc?.start.line;
      if (isFn(n)) {
        functions++;
        if (n.async) emit("async-function", "syntax", line);
        const s = shape(n);
        if (s)
          emit(accumulator(n) ?? "function-shape", "normalized AST", line, s);
      }
      const mod =
        n.source?.value ??
        (n.type === "CallExpression" &&
        (n.callee?.name === "require" || n.callee?.type === "Import")
          ? n.arguments?.[0]?.value
          : null);
      if (typeof mod === "string")
        for (const lib of libraries)
          if (mod === lib || mod.startsWith(lib + "/"))
            emit(lib, "import", line);
      if (n.type === "Identifier" && n.name === "__webpack_require__")
        emit("webpack-runtime", "identifier", line);
      if (
        n.type === "CallExpression" &&
        n.callee.object?.name === "JSON" &&
        !n.callee.computed
      ) {
        if (n.callee.property?.name === "parse")
          emit("json-parse", "call", line);
        if (n.callee.property?.name === "stringify")
          emit("json-serialize", "call", line);
      }
      for (const v of Object.values(n)) {
        if (Array.isArray(v)) {
          for (const x of v) if (x?.type) stack.push(x);
        } else if (v?.type) stack.push(v);
      }
    }
  }
  return { items: [...found.values()], notes };
}
