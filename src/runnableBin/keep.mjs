// The finished files of a build, copied to where no program of Bro's can
// write (contract 35). The app starts it in a lock of its own: it reads the
// runnable's temporary folder and writes the new build's folder, nothing else.
//
//   node keep.mjs <the build's output> <the new, empty folder>

import crypto from "node:crypto";
import { constants } from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";

const [, , from, to] = process.argv;

const MAX_FILES = 3000;
const MAX_FILE_BYTES = 50 * 1024 * 1024;
const MAX_ALL_BYTES = 400 * 1024 * 1024;
/** Names every address, disk and site takes. */
const NAME = /^[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}$/;
/** But Windows: these are devices there, whatever comes after a dot, and no name ends with a dot. Told there only: on a Mac a page with
 *  such a file plays, and a site's own rules (runnableSite.cjs) hold it back at its finish, as they always did. */
const WINDOWS = (process.env.RUNNABLE_PLATFORM ?? process.platform) === "win32";
const NOT_ON_WINDOWS = /^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)|\.$/i;
/** What a system writes into a folder for itself (as in files.mjs). */
const LEFT_OUT = /^(?:\.DS_Store|Thumbs\.db|desktop\.ini)$/i;
/** Windows' faults for a file a scanner has just open. */
const HELD = new Set(["EBUSY", "EPERM", "EACCES"]);
const READ = constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK;

const files = [];
let bytes = 0;

/** To read, once nobody holds it any more: for about a second. */
async function opened(file) {
  for (let wait = 20; ; wait *= 2) {
    try {
      return await fs.open(file, READ);
    } catch (error) {
      if (!WINDOWS || !HELD.has(error?.code) || wait > 640) throw error;
      await new Promise((resolve) => setTimeout(resolve, wait));
    }
  }
}

async function walk(folder) {
  for (const entry of await fs.readdir(path.join(from, folder), { withFileTypes: true })) {
    const name = folder === "" ? entry.name : `${folder}/${entry.name}`;
    if (entry.name.endsWith(".map") || LEFT_OUT.test(entry.name)) continue;
    if (!NAME.test(entry.name)) throw new Error(`Rename "${name}": letters, digits, dots, - and _ only.`);
    if (WINDOWS && NOT_ON_WINDOWS.test(entry.name)) throw new Error(`Rename "${name}": Windows can't have that name.`);
    if (entry.isDirectory()) {
      if (name.split("/").length > 10) throw new Error(`"${name}" is too many folders deep.`);
      await fs.mkdir(path.join(to, name));
      await walk(name);
      continue;
    }
    if (!entry.isFile()) throw new Error(`"${name}" is a link. Put the file itself there.`);
    const source = await opened(path.join(from, name));
    try {
      const stat = await source.stat();
      if (!stat.isFile()) throw new Error(`"${name}" is not a file.`);
      if (stat.size > MAX_FILE_BYTES) throw new Error(`"${name}" is ${Math.round(stat.size / 1024 / 1024)} MB: 50 MB a file at most.`);
      const data = await source.readFile();
      bytes += data.length;
      if (bytes > MAX_ALL_BYTES || files.length >= MAX_FILES) throw new Error("The finished files are more than 400 MB or 3000 files.");
      await fs.writeFile(path.join(to, name), data, { flag: "wx", mode: 0o644 });
      files.push({ path: name, bytes: data.length, sha256: crypto.createHash("sha256").update(data).digest("hex") });
    } finally {
      await source.close();
    }
  }
}

let answer;
try {
  await walk("");
  files.sort((a, b) => (a.path < b.path ? -1 : 1));
  answer = { ok: true, files, bytes };
} catch (error) {
  // Node's own words name the whole path, and the person's name in it.
  const said = error?.syscall ? `${error.code} (${error.syscall})` : String(error?.message ?? error);
  answer = { ok: false, message: said.split("\n")[0].slice(0, 400) };
}
process.stdout.write(JSON.stringify(answer));
