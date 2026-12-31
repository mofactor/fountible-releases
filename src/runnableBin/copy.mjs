// The files Bro works with, copied whole from one folder to another (contract
// 36): what made a finished build is kept this way, and put back this way. The
// app starts it in a lock of its own: it reads the one folder and writes the
// other, which is new and empty and which no program of Bro's can write.
//
//   node copy.mjs <folder> <the new, empty folder>
//
// Its answer lists the copy, not the source: a program of Bro's may still be
// writing there. The libraries stay behind, and what a system writes into
// folders for itself.
//
// What is there is copied whatever it is called, as long as the system can have
// that name: an app from before the file tool's rule for new names (files.mjs)
// has to go on, and so has one whose program made such a file.

import { execFile } from "node:child_process";
import crypto from "node:crypto";
import { constants } from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";

const [, , from, to] = process.argv;

const MAX_FILES = 5000;
const MAX_FILE_BYTES = 100 * 1024 * 1024;
const MAX_ALL_BYTES = 400 * 1024 * 1024;
/** Counting ends here: a folder with this many is refused anyway. */
const MOST_COUNTED = 50_000;
/** On a Mac, a file from this size on shares its room on the disk with its copy (`cp -c`): Node's own copying doesn't do that there. */
const SHARED_FROM = 32 * 1024;
const CP = "/bin/cp";
/** So many go in one start of it. */
const AT_ONCE = 400;
const MB = 1024 * 1024;
/** Whose rules hold: a test may say it is on Windows. */
const WINDOWS = (process.env.RUNNABLE_PLATFORM ?? process.platform) === "win32";
/** What a system writes into a folder for itself, and the names Windows keeps for devices (both as in files.mjs). */
const LEFT_OUT = /^(?:\.DS_Store|Thumbs\.db|desktop\.ini)$/i;
const DEVICE = /^(?:con|prn|aux|nul|conin\$|conout\$|com[0-9\u00b9\u00b2\u00b3]|lpt[0-9\u00b9\u00b2\u00b3]) *(?:\.|$)/i;
/** Windows' faults for a file somebody else has open. */
const HELD = new Set(["EBUSY", "EPERM", "EACCES"]);

/** A fault Bro is told in these words. */
class Told extends Error {}

/** The file tool's own rules for a name that is there (files.mjs `relative`). Node can give a file a name on Windows that no other program there can use. */
function checkName(name) {
  const parts = name.split("/");
  if (name.length > 240) throw new Told(`"${name.slice(0, 120)}…" is too long a path: 240 characters at most. Shorten it.`);
  if (parts.length > 12) throw new Told(`"${name}" is too many folders deep: 12 at most. Move it up.`);
  const strange = WINDOWS ? parts.find((part) => /[<>:"|?*]|[. ]$/.test(part) || DEVICE.test(part)) : undefined;
  if (strange !== undefined) throw new Told(`Rename "${name}" with a Node script: Windows can't have ${JSON.stringify(strange)} as a name, and the shell can't reach it.`);
  if (/[\u0000-\u001f\u007f\\]/.test(name) || name !== name.trim() || parts.some((part) => part.toLowerCase() === "node_modules")) {
    throw new Told(`Rename ${JSON.stringify(name)}: that name can't be kept.`);
  }
}

const files = [];
let counted = 0;
/** The folder that holds the most files itself, for the words about too many. */
let fullest = { name: "", files: 0 };

async function walk(folder) {
  let here = 0;
  const entries = await fs.readdir(path.join(from, folder), { withFileTypes: true }).catch((error) => {
    throw folder === "" ? error : new Told(`The folder "${folder}" can't be opened. Open it with a command (chmod u+rwx), or remove it.`);
  });
  for (const entry of entries) {
    const name = folder === "" ? entry.name : `${folder}/${entry.name}`;
    if (entry.name === "node_modules" || LEFT_OUT.test(entry.name) || counted > MOST_COUNTED) continue;
    if (entry.isDirectory()) {
      if (name.split("/").length > 12) checkName(name);
      await walk(name);
      continue;
    }
    if (entry.isSymbolicLink()) throw new Told(`"${name}" is a link. Put the file itself there, or remove it.`);
    if (!entry.isFile()) throw new Told(`"${name}" is not a file. Remove it.`);
    checkName(name);
    const { size, mode } = await fs.lstat(path.join(from, name));
    if (size > MAX_FILE_BYTES) throw new Told(`"${name}" is ${Math.ceil(size / MB)} MB: 100 MB a file at most. Make it smaller, or remove it.`);
    files.push({ path: name, bytes: size, mode });
    counted += 1;
    here += 1;
  }
  if (here > fullest.files) fullest = { name: folder, files: here };
}

function checkAll() {
  if (files.length > MAX_FILES) {
    const most = fullest.name === "" ? "" : ` Most of them are in "${fullest.name}".`;
    throw new Told(`The folder has more than ${MAX_FILES} files.${most} Remove those the page doesn't need, or put many small ones into one.`);
  }
  if (files.reduce((sum, file) => sum + file.bytes, 0) > MAX_ALL_BYTES) {
    const largest = [...files].sort((a, b) => b.bytes - a.bytes).slice(0, 5).map((file) => `${file.path} (${Math.ceil(file.bytes / MB)} MB)`).join(", ");
    throw new Told(`The folder is more than 400 MB. The largest files: ${largest}. Make them smaller, or remove what the page doesn't need.`);
  }
  const seen = new Map();
  const check = (name) => {
    const key = name.normalize("NFC").toLowerCase();
    const other = seen.get(key) ?? name;
    if (other !== name) {
      const how = other.normalize("NFC") === name.normalize("NFC") ? 'are the same name in two spellings (an "\u00e9" as one letter, and as two)' : "differ only in capitals";
      throw new Told(`"${other}" and "${name}" ${how}. Rename one.`);
    }
    seen.set(key, name);
  };
  for (const { path: name } of files) {
    const parts = name.split("/");
    for (let at = 1; at <= parts.length; at += 1) check(parts.slice(0, at).join("/"));
  }
}

/** `work` for each of `list`, a few at a time. */
async function each(list, work) {
  const left = [...list];
  await Promise.all(Array.from({ length: 6 }, async () => {
    for (let one = left.shift(); one !== undefined; one = left.shift()) await work(one);
  }));
}

/** The big ones on a Mac, folder by folder. What it couldn't do is copied the plain way after it. */
async function share() {
  if (WINDOWS || process.platform !== "darwin") return;
  const byFolder = new Map();
  for (const file of files) {
    if (file.bytes < SHARED_FROM) continue;
    const folder = path.dirname(file.path);
    byFolder.set(folder, [...(byFolder.get(folder) ?? []), path.join(from, file.path)]);
  }
  const starts = [...byFolder].flatMap(([folder, list]) =>
    Array.from({ length: Math.ceil(list.length / AT_ONCE) }, (_, at) => [...list.slice(at * AT_ONCE, (at + 1) * AT_ONCE), path.join(to, folder)]));
  await each(starts, (args) => new Promise((resolve) => execFile(CP, ["-c", ...args], () => resolve())));
}

/** A file's bytes. On Windows a scanner holds one it has just seen for a moment: it is tried again, for about a second. */
async function bytesOf(name) {
  for (let wait = 20; ; wait *= 2) {
    try {
      const source = await fs.open(path.join(from, name), "r");
      try {
        if ((await source.stat()).size > MAX_FILE_BYTES) throw changed(name);
        return await source.readFile();
      } finally {
        await source.close();
      }
    } catch (error) {
      if (!HELD.has(error?.code) || wait > 640) throw error;
      await new Promise((resolve) => setTimeout(resolve, wait));
    }
  }
}

/** A program of Bro's may have changed it since it was looked at. */
const changed = (name) => new Told(`"${name}" was changed while it was copied. End the program that writes it, and try again.`);
const listed = (name, data) => ({ path: name, bytes: data.length, sha256: crypto.createHash("sha256").update(data).digest("hex") });

async function copy({ path: name, mode }) {
  const file = path.join(to, name);
  if (WINDOWS) {
    // Its bytes and nothing else. Windows' own copying (Node's copyFile there) also takes the marks on a file (hidden, from the
    // internet, read only, which would end the next change of it) and the parts hidden behind its name, which no list here
    // counts. Nor does it share the room of the two on an ordinary disk there.
    const data = await bytesOf(name);
    await fs.writeFile(file, data, { flag: "wx" });
    return listed(name, data);
  }
  if ((await fs.lstat(file).catch(() => null)) === null) {
    await fs.copyFile(path.join(from, name), file, constants.COPYFILE_FICLONE | constants.COPYFILE_EXCL);
  }
  await fs.chmod(file, mode & 0o100 ? 0o700 : 0o600);
  const stat = await fs.lstat(file);
  if (!stat.isFile() || stat.size > MAX_FILE_BYTES) throw changed(name);
  return listed(name, await fs.readFile(file));
}

let answer;
try {
  await walk("");
  checkAll();
  for (const folder of new Set(files.map((file) => path.dirname(file.path)))) await fs.mkdir(path.join(to, folder), { recursive: true });
  await share();
  const done = [];
  await each(files, async (file) => {
    try {
      done.push(await copy(file));
    } catch (error) {
      if (error instanceof Told) throw error;
      if (error?.code === "ENOSPC" || error?.code === "EDQUOT") throw new Told("There is no room left on this computer's disk.");
      const why = error?.code === "ENOENT" ? "went away while it was copied. End the program that removes it, and try again"
        : WINDOWS && HELD.has(error?.code) ? "is open in another program. End the command that uses it, and try again" : "can't be read. Remove it, or write it again";
      throw new Told(`"${file.path}" ${why}.`);
    }
  });
  done.sort((a, b) => (a.path < b.path ? -1 : 1));
  const bytes = done.reduce((sum, file) => sum + file.bytes, 0);
  if (bytes > MAX_ALL_BYTES) throw new Told("The folder is more than 400 MB.");
  answer = { ok: true, files: done, bytes };
} catch (error) {
  // Node's own words name the whole path, and the person's name in it.
  const said = error?.syscall ? `${error.code} (${error.syscall})` : String(error?.message ?? error);
  answer = { ok: false, message: said.split("\n")[0].slice(0, 600) };
}
process.stdout.write(JSON.stringify(answer));
