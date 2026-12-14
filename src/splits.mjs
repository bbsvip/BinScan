import fs from "node:fs";
import path from "node:path";
import { createHash, randomUUID } from "node:crypto";
import { crc32 } from "node:zlib";
import { promisify } from "node:util";
import yauzl from "yauzl";
import { inputs, hash, db } from "./project.mjs";
export const archiveName = (n) => /\.(?:xapk|apks|zip)$/i.test(n);
async function inspect(filename, target) {
  const zip = await promisify(yauzl.open)(filename, {
    lazyEntries: true,
    autoClose: false,
    strictFileNames: true,
  });
  const list = [],
    directory = [];
  let nameBytes = 0;
  let manifest = false,
    total = 0,
    tmp;
  const seen = new Set();
  try {
    if (zip.entryCount > 100000) throw Error("Archive entry limit");
    while (true) {
      const entry = await new Promise((resolve, reject) => {
        const clean = () => {
          zip.off("entry", item);
          zip.off("end", end);
          zip.off("error", error);
        };
        const item = (e) => {
            clean();
            resolve(e);
          },
          end = () => item(null),
          error = (e) => {
            clean();
            reject(e);
          };
        zip.once("entry", item);
        zip.once("end", end);
        zip.once("error", error);
        zip.readEntry();
      });
      if (!entry) break;
      const name = entry.fileName;
      if ((nameBytes += Buffer.byteLength(name)) > 8 * 1024 ** 2)
        throw Error("Archive name budget exceeded");
      if (!target)
        directory.push([name, [entry.uncompressedSize, entry.crc32]]);
      if (name === "manifest.json") manifest = true;
      if (!/\.apk$/i.test(name)) continue;
      if (
        name.length > 512 ||
        /[:\\\x00-\x1f]/.test(name) ||
        name.split("/").some((x) => !x || x === "." || x === "..") ||
        seen.has(name)
      )
        throw Error("Unsafe or duplicate APK member");
      seen.add(name);
      if (
        list.length >= 256 ||
        (total += entry.uncompressedSize) > 1024 ** 3 ||
        entry.uncompressedSize > 512 * 1024 ** 2
      )
        throw Error("Split size/count limit");
      if (target && target !== name) continue;
      const stream = await promisify(zip.openReadStream.bind(zip))(entry);
      const h = createHash("sha256");
      let bytes = 0,
        crc = 0,
        fd;
      if (target) {
        tmp = path.join(inputs, "." + randomUUID() + ".tmp");
        fd = fs.openSync(tmp, "wx");
      }
      try {
        for await (const data of stream) {
          bytes += data.length;
          if (bytes > entry.uncompressedSize)
            throw Error("Invalid member size");
          h.update(data);
          crc = crc32(data, crc);
          if (fd !== undefined && fs.writeSync(fd, data) !== data.length)
            throw Error("Short write");
        }
      } finally {
        if (fd !== undefined) fs.closeSync(fd);
      }
      if (bytes !== entry.uncompressedSize || crc !== entry.crc32)
        throw Error("Split integrity failed");
      list.push({ name, size: bytes, sha256: h.digest("hex") });
    }
    if (target) {
      if (!tmp) throw Error("APK member not found");
      return { tmp, member: list[0] };
    }
    return {
      format: list.length ? (manifest ? "XAPK" : "APKS/ZIP") : "ZIP",
      members: list,
      directory,
    };
  } catch (e) {
    if (tmp) fs.rmSync(tmp, { force: true });
    throw e;
  } finally {
    zip.close();
  }
}
export async function splitInfo(p, sha, refresh = false) {
  db.exec(
    "CREATE TABLE IF NOT EXISTS split_index(sha TEXT PRIMARY KEY,body TEXT)",
  );
  const prev = db.prepare("SELECT body FROM split_index WHERE sha=?").get(sha);
  if (prev && !refresh) {
    const row = JSON.parse(prev.body);
    if (row.directory) return row;
  }
  const data = await inspect(p);
  db.prepare("INSERT OR REPLACE INTO split_index VALUES(?,?)").run(
    sha,
    JSON.stringify(data),
  );
  return data;
}
export async function resolveMember(name, file) {
  const [archive, ...parts] = name.split("/"),
    target = parts.join("/");
  if (
    !archiveName(archive) ||
    !target ||
    !target.toLowerCase().endsWith(".apk")
  )
    throw Error("Use a filename or archive.xapk/member.apk");
  const p = file(archive),
    sha = await hash(p);
  const { members } = await splitInfo(p, sha);
  const selected = members.find((m) => m.name === target);
  if (!selected || !/^[a-f0-9]{64}$/.test(selected.sha256))
    throw Error("Unknown APK member");
  const local = `split-${selected.sha256}.apk`,
    dest = path.join(inputs, local);
  if (!fs.existsSync(dest)) {
    const { tmp, member } = await inspect(p, target);
    try {
      if (member.sha256 !== selected.sha256) throw Error("Split changed");
      fs.copyFileSync(tmp, dest, fs.constants.COPYFILE_EXCL);
    } finally {
      fs.rmSync(tmp, { force: true });
    }
  }
  if ((await hash(file(local))) !== selected.sha256)
    throw Error("Materialized member changed");
  return {
    local,
    splits: {
      container: archive,
      attached: [target],
      unattached: members.map((m) => m.name).filter((n) => n !== target),
      merged: false,
    },
  };
}
