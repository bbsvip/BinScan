import fs from "node:fs";
import { executable } from "./registry.mjs";
import path from "node:path";
import { randomUUID } from "node:crypto";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import * as asar from "@electron/asar";
import { project } from "./project.mjs";
import { root, cacheEnv, dir, javaArgs } from "./cache.mjs";
const exec = promisify(execFile);
export function packages(p, { query, offset, limit, member }) {
  if (/\.asar$/i.test(p)) {
    const header = Buffer.alloc(8),
      handle = fs.openSync(p, "r");
    try {
      fs.readSync(handle, header, 0, 8, 0);
    } finally {
      fs.closeSync(handle);
    }
    if (header.readUInt32LE(4) > 16777216) throw Error("Oversized ASAR index");
    asar.uncache(p);
    const tree = asar.getRawHeader(p).header;
    if (member) {
      const parts = member.split("/");
      let item = tree;
      for (const k of parts) {
        if (
          !k ||
          k === "." ||
          k === ".." ||
          /[\\:\0]/.test(k) ||
          !item.files ||
          !Object.hasOwn(item.files, k)
        )
          throw Error("Invalid member");
        item = item.files[k];
        if (item.link || item.unpacked)
          throw Error("Linked or external member");
      }
      if (
        !Number.isSafeInteger(item.size) ||
        item.size < 0 ||
        item.size > 8388608 ||
        !/\.(?:[cm]?js|ts|json|map|css|html)$/i.test(member)
      )
        throw Error("Expected a small embedded text member");
      const text = asar.extractFile(p, member, false).toString("utf8");
      return {
        member,
        length: text.length,
        excerpt: text.slice(offset, offset + 10000),
      };
    }
    const files = [];
    function walk(node, prefix = "", depth = 0) {
      if (depth > 80 || files.length > 100000)
        throw Error("ASAR index too large");
      for (const [name, v] of Object.entries(node.files ?? {})) {
        if (v.files) walk(v, prefix + name + "/", depth + 1);
        else
          files.push({
            name: prefix + name,
            bytes: v.size,
            unpacked: !!v.unpacked,
            link: !!v.link,
          });
      }
    }
    walk(tree);
    const meta = tree.files?.["package.json"];
    let main;
    if (
      meta &&
      !meta.unpacked &&
      !meta.link &&
      Number.isSafeInteger(meta.size) &&
      meta.size >= 0 &&
      meta.size < 1048576
    )
      main = JSON.parse(asar.extractFile(p, "package.json").toString()).main;
    const rows = files.filter((x) => x.name.includes(query));
    return {
      format: "ASAR",
      main,
      nativeModules: files.filter((x) => /\.node$/i.test(x.name)).length,
      sourceMaps: files.filter((x) => /\.map$/i.test(x.name)).length,
      externalMembers: files.filter((x) => x.unpacked).length,
      count: rows.length,
      rows: rows.slice(offset, offset + limit),
    };
  }
  const fd = fs.openSync(p, "r");
  try {
    const size = fs.fstatSync(fd).size,
      read = (pos, len) => {
        if (pos < 0 || len < 0 || pos + len > size)
          throw Error("Outside package");
        const b = Buffer.alloc(len);
        if (fs.readSync(fd, b, 0, len, pos) !== len) throw Error("Short read");
        return b;
      };
    const tail = read(Math.max(size - 1048576, 0), Math.min(size, 1048576));
    const i = tail.lastIndexOf(Buffer.from("4d45490c0b0a0b0e", "hex"));
    if (i >= 0 && i + 88 <= tail.length) {
      const cookie = size - tail.length + i,
        start = cookie + 88 - tail.readUInt32BE(i + 8),
        toc = start + tail.readUInt32BE(i + 12),
        len = tail.readUInt32BE(i + 16);
      if (start < 0 || toc < start || toc + len > cookie || len > 16777216)
        throw Error("Invalid or oversized PyInstaller directory");
      const b = read(toc, len),
        rows = [];
      for (let at = 0; at < len;) {
        const n = b.readUInt32BE(at);
        if (n < 18 || at + n > len) throw Error("Invalid package record");
        const name = b.toString("utf8", at + 18, at + n).split("\0")[0];
        if (name.includes(query))
          rows.push([
            name,
            String.fromCharCode(b[at + 17]),
            b.readUInt32BE(at + 12),
          ]);
        at += n;
      }
      return {
        format: "PyInstaller candidate",
        python: tail.readUInt32BE(i + 20),
        count: rows.length,
        rows: rows.slice(offset, offset + limit),
      };
    }
    const markers = new Set(),
      pythonLibraries = new Set();
    for (let pos = 0; pos < size; pos += 1048576) {
      const b = read(pos, Math.min(1048640, size - pos));
      for (const hit of b
        .toString("latin1")
        .matchAll(/python3[0-9]{0,2}(?:t|_d)?\.dll/gi))
        pythonLibraries.add(hit[0].toLowerCase());
      for (const s of [
        "NUITKA_ONEFILE",
        "__nuitka",
        "Nuitka",
        "NUITKA_PYTHONPATH",
        "Py_Initialize",
        "python3.dll",
      ])
        if (b.includes(s) || b.includes(Buffer.from(s, "utf16le")))
          markers.add(s);
    }
    return {
      format: [...markers].some((x) => /nuitka/i.test(x))
        ? "Nuitka candidate"
        : "Unknown",
      markers: [...markers],
      pythonLibraries: [...pythonLibraries],
      packaging: markers.has("NUITKA_ONEFILE")
        ? "possible onefile"
        : "undetermined",
      advisoryOnly: true,
      notes:
        "Markers are not proof. Native compiler output is not Python bytecode. Review PE imports and metadata via Zword.",
    };
  } finally {
    fs.closeSync(fd);
  }
}
export async function android(p) {
  const directory = randomUUID(),
    out = path.join(project.folder, "android", directory);
  await exec(
    executable("java"),
    [
      ...javaArgs("apktool"),
      "-jar",
      executable("apktool"),
      "d",
      "-s",
      "-p",
      dir("apktool", "framework"),
      "-o",
      out,
      p,
    ],
    {
      env: { ...process.env, ...cacheEnv("apktool") },
      cwd: dir("apktool"),
      windowsHide: true,
      timeout: 170000,
      maxBuffer: 4194304,
    },
  );
  const xml = fs.readFileSync(path.join(out, "AndroidManifest.xml"), "utf8");
  return {
    directory,
    manifest: `android/${directory}/AndroidManifest.xml`,
    components: [
      ...xml.matchAll(
        /<(activity|service|receiver|provider|uses-permission)\b[^>]*?android:name="([^"]+)"/g,
      ),
    ].map((m) => [m[1], m[2]]),
  };
}
export async function device(a) {
  if (a.action !== "status" && !a.confirmed)
    throw Error("Ask the user to connect and approve the test device first");
  const options = {
    timeout: 15000,
    windowsHide: true,
    env: {
      ...process.env,
      TEMP: dir("mobile", "tmp"),
      TMP: dir("mobile", "tmp"),
      PYTHONDONTWRITEBYTECODE: "1",
    },
  };
  const python = a.action === "android_memory" ? null : executable("frida");
  const adb = ["status", "android_memory"].includes(a.action)
    ? executable("adb")
    : null;
  if (a.action === "status")
    return {
      adb: (await exec(adb, ["version"], options)).stdout.split("\n")[0],
      frida: (
        await exec(
          python,
          ["-c", "import frida;print(frida.__version__)"],
          options,
        )
      ).stdout.trim(),
      connected: "not queried",
    };
  if (a.action === "usb")
    return {
      fridaUSB: JSON.parse(
        (
          await exec(
            python,
            [
              "-c",
              'import frida,json;print(json.dumps(sum(d.type=="usb" for d in frida.enumerate_devices())))',
            ],
            options,
          )
        ).stdout,
      ),
    };
  if (!a.app) throw Error("Specify an authorized test app identifier");
  if (a.action === "ios_app") {
    const script = `import frida,sys,json\nds=[d for d in frida.enumerate_devices() if d.type=='usb']\nif len(ds)!=1: raise RuntimeError('Connect exactly one test device')\nd=ds[0]\nif d.query_system_parameters().get('os',{}).get('id')!='ios': raise RuntimeError('Expected iOS')\na=d.enumerate_applications(identifiers=[sys.argv[1]],scope='minimal')\nprint(json.dumps({'present':bool(a),'running':any(x.pid for x in a)}))`;
    return JSON.parse(
      (await exec(python, ["-c", script, a.app], options)).stdout,
    );
  }
  const { stdout } = await exec(
    adb,
    ["-d", "shell", "dumpsys", "meminfo", a.app],
    options,
  );
  return {
    app: a.app,
    totalPssKiB: Number(stdout.match(/TOTAL PSS:\s*(\d+)/)?.[1]) || null,
    observedAt: new Date().toISOString(),
  };
}

// Paths sent to cmd.exe are controlled deployment paths, never input filenames.
export async function crosscheck(p, zword) {
  const image = zword?.observed?.image;
  if (!image || !["pe", "elf", "macho"].includes(image.format))
    throw Error("Needs Zword native image metadata");
  const work = dir("ghidra", randomUUID()),
    env = cacheEnv("ghidra");
  const launcher = executable("ghidra"),
    scripts = path.join(root, "scripts");
  if (![work, launcher, scripts].every((x) => /^[A-Za-z]:[\\\w.\-]+$/.test(x)))
    throw Error("Unsafe deployment path");
  fs.copyFileSync(p, path.join(work, "input.bin"), fs.constants.COPYFILE_EXCL);
  try {
    const opts = [
      ...javaArgs("ghidra"),
      `-Dapplication.cachedir=${env.XDG_CACHE_HOME}`,
      `-Dapplication.tempdir=${env.TEMP}`,
      `-Dapplication.settingsdir=${env.XDG_CONFIG_HOME}`,
    ].join(" ");
    const { stdout } = await exec(
      path.join(process.env.SystemRoot, "System32", "cmd.exe"),
      [
        "/d",
        "/c",
        `${launcher} ${work} Check -import ${work}\\input.bin -noanalysis -scriptPath ${scripts} -postScript BinScanFacts.java -deleteProject`,
      ],
      {
        cwd: work,
        env: {
          ...process.env,
          ...env,
          GHIDRA_HEADLESS_JAVA_OPTIONS: opts,
          JAVA_TOOL_OPTIONS: javaArgs("ghidra").join(" "),
        },
        timeout: 150000,
        maxBuffer: 8388608,
        windowsHide: true,
      },
    );
    const match = stdout.match(/BINSCAN_FACTS=([0-9a-f]+):(\d+):([a-f0-9,]*)/i);
    if (!match)
      throw Error(
        "No Ghidra facts: " +
          stdout
            .split("\n")
            .filter((l) => /ERROR|Exception/.test(l))
            .slice(-3)
            .join(" "),
      );
    const entries = match[3]
      .split(",")
      .filter(Boolean)
      .map((s) => "0x" + s);
    return {
      scope: "Structural metadata only, not decompilation equivalence",
      zword: {
        architecture: image.architecture,
        base: image.image_base,
        entry: image.entry,
      },
      ghidra: { bits: Number(match[2]), base: "0x" + match[1], entries },
      sameBase: image.image_base
        ? BigInt(image.image_base) === BigInt("0x" + match[1])
        : null,
      entryConfirmed: image.entry
        ? entries.some((s) => BigInt(s) === BigInt(image.entry))
        : null,
    };
  } finally {
    fs.rmSync(path.join(work, "input.bin"), { force: true });
  }
}
