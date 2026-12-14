import fs from "node:fs";
import path from "node:path";

// Read central-directory names only. No decompression, scripts or provider startup.
function zipNames(fd, size, notes) {
  const tail = Buffer.alloc(Math.min(size, 65557));
  fs.readSync(fd, tail, 0, tail.length, size - tail.length);
  let pos = tail.length - 22;
  while (
    pos >= 0 &&
    !(
      tail.readUInt32LE(pos) === 0x06054b50 &&
      pos + 22 + tail.readUInt16LE(pos + 20) === tail.length
    )
  )
    pos--;
  if (pos < 0) throw Error("Missing ZIP directory");
  const count = tail.readUInt16LE(pos + 10),
    len = tail.readUInt32LE(pos + 12),
    start = tail.readUInt32LE(pos + 16);
  if (
    count === 65535 ||
    start + len > size - tail.length + pos ||
    tail.readUInt32LE(pos + 4) !== 0
  )
    throw Error("Unsupported or invalid ZIP directory");
  const buf = Buffer.alloc(Math.min(len, 4 * 1024 * 1024));
  fs.readSync(fd, buf, 0, buf.length, start);
  const names = new Set();
  let i = 0;
  for (let j = 0; j < count; j++) {
    if (j >= 20000 || i + 46 > buf.length) {
      notes.push("Partial ZIP index");
      break;
    }
    if (buf.readUInt32LE(i) !== 0x02014b50) throw Error("Invalid ZIP entry");
    const end = i + 46 + buf.readUInt16LE(i + 28),
      next = end + buf.readUInt16LE(i + 30) + buf.readUInt16LE(i + 32);
    if (next > buf.length) {
      notes.push("Partial ZIP entry");
      break;
    }
    names.add(buf.toString("utf8", i + 46, end));
    i = next;
  }
  return names;
}
export function triage(filename) {
  const fd = fs.openSync(filename, "r");
  try {
    const size = fs.fstatSync(fd).size,
      b = Buffer.alloc(Math.min(size, 262144));
    fs.readSync(fd, b, 0, b.length, 0);
    const ext = path.extname(filename).toLowerCase(),
      notes = [],
      candidates = [];
    const add = (format, confidence, evidence, suggested) =>
      candidates.push({ format, confidence, evidence, suggested });
    const magic = b.subarray(0, 4).toString("hex");
    const native = [
      "Zword: inspect_artifact",
      "Ghidra only for native cross-checks",
    ];
    if (
      ext === ".asar" &&
      b.length >= 16 &&
      b.readUInt32LE(0) === 4 &&
      b.readUInt32LE(4) <= size - 8 &&
      b.toString("utf8", 16, 26).startsWith('{"files":')
    )
      add(
        "Electron ASAR candidate",
        "medium",
        ["Pickle header and files object"],
        ["package_info"],
      );
    if (b.toString("latin1", 0, 2) === "MZ") {
      const tail = Buffer.alloc(Math.min(size, 65536));
      fs.readSync(fd, tail, 0, tail.length, size - tail.length);
      if (tail.includes(Buffer.from("4d45490c0b0a0b0e", "hex")))
        add(
          "PyInstaller candidate",
          "medium",
          ["Package cookie in tail"],
          ["package_info"],
        );
      if (
        [b, tail].some((part) =>
          ["NUITKA_ONEFILE", "__nuitka", "Nuitka"].some((m) =>
            part.includes(m),
          ),
        )
      )
        add(
          "Nuitka candidate",
          "low",
          ["Compiler marker only"],
          ["package_info", "Zword: native metadata"],
        );
      const p = b.length >= 64 ? b.readUInt32LE(60) : 0;
      if (p >= 64 && p + 26 <= b.length && b.readUInt32LE(p) === 0x4550) {
        const opt = p + 24,
          n = b.readUInt16LE(p + 20),
          kind = b.readUInt16LE(opt),
          d = kind === 0x20b ? 112 : kind === 0x10b ? 96 : 0;
        const ev = [
          "MZ + PE header",
          "machine=0x" + b.readUInt16LE(p + 4).toString(16),
        ];
        if (!d || n < d || opt + n > b.length)
          add("PE", "medium", ev, ["Zword: inspect_artifact"]);
        else if (
          b.readUInt32LE(opt + d - 4) > 14 &&
          n >= d + 120 &&
          b.readUInt32LE(opt + d + 112) &&
          b.readUInt32LE(opt + d + 116) >= 72
        ) {
          add(
            "PE managed / mixed",
            "high",
            [...ev, "CLR directory declared"],
            [
              "dotnet: list classes",
              "Zword: inspect native portions if relevant",
            ],
          );
        } else
          add(
            "PE native candidate",
            "medium",
            [...ev, "No usable CLR directory observed"],
            native,
          );
      } else notes.push("MZ only; PE signature missing or outside sample");
    } else if (["504b0304", "504b0506"].includes(magic)) {
      try {
        const names = zipNames(fd, size, notes),
          has = (re) => [...names].some((k) => re.test(k));
        if (names.has("AndroidManifest.xml")) {
          const dex = has(/^classes\d*\.dex$/),
            lib = has(/^lib\/[^/]+\/[^/]+\.so$/);
          add(
            "Android APK candidate",
            dex ? "high" : "medium",
            [
              "AndroidManifest.xml",
              ...(dex ? ["DEX entry"] : []),
              ...(lib ? ["native libraries"] : []),
            ],
            [
              "inventory",
              ...(dex ? ["JADX: load_apk"] : []),
              "Apktool separately for resources",
              ...(lib ? ["Zword for native members"] : []),
            ],
          );
        }
        if (
          names.has("BundleConfig.pb") &&
          names.has("base/manifest/AndroidManifest.xml")
        )
          add(
            "Android App Bundle",
            "high",
            ["BundleConfig.pb + base manifest"],
            ["inventory", "Inspect modules separately"],
          );
        if (has(/\.class$/))
          add(
            "JVM archive",
            "medium",
            ["Class entries"],
            ["inventory", "Zword JVM inspection"],
          );
        if (has(/\.apk$/))
          add(
            "APK collection",
            "medium",
            ["Nested APK entries"],
            ["inventory", "Triage each authorized APK separately"],
          );
        add("ZIP archive", "high", ["ZIP directory"], ["inventory"]);
      } catch (e) {
        notes.push(e.message);
      }
    } else if (
      [
        "7f454c46",
        "0061736d",
        "cffaedfe",
        "cefaedfe",
        "feedface",
        "feedfacf",
      ].includes(magic)
    )
      add(
        magic === "7f454c46"
          ? "ELF"
          : magic === "0061736d"
            ? "WebAssembly"
            : "Mach-O",
        "medium",
        [magic],
        native,
      );
    else if (/^dex\n\d{3}\x00/.test(b.toString("latin1", 0, 8)))
      add("Android DEX", "medium", ["DEX magic"], ["Zword DEX inspection"]);
    else if (magic === "cafebabe")
      add(
        "JVM class or universal Mach-O",
        "low",
        ["Shared magic cafebabe"],
        ["Zword: inspect_artifact"],
      );
    else if (b.length && !b.includes(0)) {
      const text = b.toString("utf8");
      if (size === b.length && text.trimStart().startsWith("{"))
        try {
          const m = JSON.parse(text);
          if (
            m.version === 3 &&
            Array.isArray(m.sources) &&
            typeof m.mappings === "string"
          )
            add(
              "Source map",
              "high",
              ["v3 sources + mappings"],
              ext === ".map" ? ["web"] : ["Verify and stage as .map for web"],
            );
        } catch {}
      if (!candidates.length && /\.(?:[cm]?[jt]sx?)$/.test(ext))
        add(
          "JavaScript / TypeScript",
          "low",
          ["Text sample and filename only"],
          ["web: validate AST"],
        );
    }
    const hints = {
      ".apk": /Android APK/,
      ".exe": /PE/,
      ".dll": /PE/,
      ".so": /ELF/,
      ".wasm": /WebAssembly/,
      ".map": /Source map/,
      ".js": /JavaScript/,
    };
    if (hints[ext] && !candidates.some((c) => hints[ext].test(c.format)))
      notes.push("Extension not corroborated; verify independently");
    if (!candidates.length)
      add(
        "Unknown",
        "low",
        ["Insufficient structural evidence"],
        ["inventory", "Manual format review"],
      );
    return {
      advisoryOnly: true,
      bytes: size,
      headerBytes: b.length,
      candidates,
      notes,
    };
  } finally {
    fs.closeSync(fd);
  }
}
