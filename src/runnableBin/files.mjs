// Bro's file tool for a runnable (contract 35). The app starts it inside the
// lock (runnableLock.cjs), one start per request: whatever Bro's programs left
// in the folder (a link that leads out of it, say), this can reach nothing the
// lock doesn't. The request comes in on stdin and the answer goes out on
// stdout, both JSON. It runs in the runnable's work folder.
//
//   node files.mjs <work folder> <temporary folder> <libraries>

import crypto from "node:crypto";
import { createRequire, SourceMap } from "node:module";
import fs from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";

const [, , ROOT, TEMP, KIT] = process.argv;
/** Whose rules hold: a test may say it is on Windows. The app hands in the whole environment, so nobody else can. */
const WINDOWS = (process.env.RUNNABLE_PLATFORM ?? process.platform) === "win32";

const MAX_LISTED = 400;
const MAX_CHANGED = 40;
/** So many files are compared side by side. */
const AT_ONCE = 8;
const MAX_TEXT_BYTES = 4 * 1024 * 1024;
const MAX_ANSWER = 20_000;
const MAX_SAVED_BYTES = 40 * 1024 * 1024;
const PICTURE_SIDE = 1280;
const PICTURE = /\.(?:png|jpe?g|webp|gif|avif|tiff?)$/i;
const SAVED = /\.(?:png|jpe?g|webp|glb|gltf|bin|json|wav|mp3|ogg|hdr|exr|ktx2|svg|txt)$/i;

/** What a system writes into a folder for itself. It is never listed, compared or copied (copy.mjs, keep.mjs, runnableStore.cjs). */
const LEFT_OUT = /^(?:\.DS_Store|Thumbs\.db|desktop\.ini)$/i;
/** Windows keeps these names for devices, whatever comes after a dot (also in copy.mjs, keep.mjs, runnableStore.cjs). */
const DEVICE = /^(?:con|prn|aux|nul|conin\$|conout\$|com[0-9\u00b9\u00b2\u00b3]|lpt[0-9\u00b9\u00b2\u00b3]) *(?:\.|$)/i;
/** So long a new file's path may be. Windows' own programs stop at 259 for a whole one, and the folders above take up to 121 (runnableStore.cjs). */
const MAX_NEW_PATH = 130;
/** Windows' faults for a file somebody else has open: a scanner for a moment, a program for as long as it runs.
 *  UNKNOWN is one that is drawn into a program's memory, which Node has no word for. */
const HELD = new Set(["EBUSY", "EPERM", "EACCES", "UNKNOWN"]);

/** A fault the person's AI is told in these words. */
class Told extends Error {}

const literal = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** A folder in a text, however it is written there: with either slash, one or two of them, in any case, or as an address (as in build.mjs). */
const written = (folder) => {
  const parts = folder.split(/[\\/]+/).map((part) => `(?:${[...new Set([part, encodeURI(part)])].map(literal).join("|")})`);
  return new RegExp(`(?:file:[\\\\/]*|[\\\\/]+\\?[\\\\/]+)?${parts.join("[\\\\/]+")}(?:[\\\\/]+|(?=$|[\\s'"\`),:;]))`, "gi");
};

/** Every place of this computer an answer could name, and what Bro knows it as. The person's name is in them. */
const PLACES = [
  [ROOT, "", "the folder"], [KIT, "node_modules/", "node_modules"], [TEMP, "$TMPDIR/", "$TMPDIR"], [import.meta.dirname, "", "the app"],
  [/^(?:[A-Za-z]:)?[\\/]Users[\\/][^\\/]+/i.exec(ROOT ?? "")?.[0], "~/", "~"],
].filter(([folder]) => folder).map(([folder, inside, itself]) => [written(folder), inside, itself]);
const unplaced = (text) =>
  PLACES.reduce((said, [place, inside, itself]) => said.replace(place, (found) => (/[\\/]$/.test(found) ? inside : itself)), String(text ?? ""));

/** The path a request names, relative to the work folder. A leading "./" or
 *  "/" is forgiven: both mean the folder here. So are Windows' "\\", which no
 *  file here has in its name (copy.mjs keeps none), and the folder's whole
 *  path, which a command may have shown. */
function relative(name) {
  if (typeof name !== "string" || name.trim() === "") throw new Told("A file needs a path, such as src/main.js.");
  const plain = path.posix.normalize(unplaced(name.trim()).replaceAll("\\", "/").replace(/^(?:\.?\/)+/, ""));
  const parts = plain.split("/");
  if (WINDOWS && /^[A-Za-z]:$/.test(parts[0])) throw new Told("Give a file's path from the folder on, such as src/main.js.");
  if (plain === "." || plain.length > 240 || parts.length > 12 || parts.includes("..") || /[\u0000-\u001f\u007f]/.test(plain)) {
    throw new Told(`"${name.slice(0, 120)}" is not a path inside the folder.`);
  }
  if (parts.includes("node_modules")) throw new Told("node_modules holds the ready-made libraries: it can be read with a command, not written.");
  return plain;
}

/** The names in each folder that was asked for, and the ones this call adds. */
const known = new Map();
async function namesIn(folder) {
  if (!known.has(folder)) known.set(folder, new Set(await fs.readdir(path.join(ROOT, folder)).catch(() => [])));
  return known.get(folder);
}

/** The name as the folder has it: an "\u00e9" may be written as one letter or as two, and nobody sees which. */
const asThere = (names, part) => (names.has(part) ? part : [...names].find((name) => name.normalize("NFC") === part.normalize("NFC")));
const nameKey = (name) => name.normalize("NFC").toLowerCase();

/** The path of a file that is there, as the folder has it. */
async function thereAs(plain) {
  if (await fs.lstat(path.join(ROOT, plain)).then(() => true, () => false)) return plain;
  const parts = [];
  for (const part of plain.split("/")) parts.push(asThere(await namesIn(parts.join("/")), part) ?? part);
  return parts.join("/");
}

/** Why no new file or folder gets this name, in words, or null. */
function partProblem(part) {
  const no = `The design may be opened on Windows, which can't have ${JSON.stringify(part)} as a name`;
  if (/[<>:"|?*]/.test(part)) return `${no}: leave out < > : " | ? and *.`;
  if (/[. ]$/.test(part)) return `${no}: end it with something else than a dot or a space.`;
  if (DEVICE.test(part)) return `${no}: it keeps that one for itself. "_${part}" would do.`;
  if (LEFT_OUT.test(part)) return `A computer keeps its own notes in "${part}", so a file of that name isn't kept with the app. Call it something else.`;
  return null;
}

/**
 * Where a file is written. One that is there is written, whatever it is
 * called: an app from before this rule, or a program of its own, may have made
 * it. A new one gets a name every system can have, since a design goes from a
 * Mac to Windows and back; so does each new folder on the way to it.
 */
async function placeFor(plain) {
  const parts = [];
  let isNew = false;
  for (const part of plain.split("/")) {
    const names = await namesIn(parts.join("/"));
    const there = asThere(names, part);
    if (there === undefined) {
      const other = [...names].find((name) => nameKey(name) === nameKey(part));
      if (other !== undefined) {
        throw new Told(`"${[...parts, part].join("/")}" differs only in capitals from "${[...parts, other].join("/")}", which is there. Most computers take the two for one: use the name that is there. Nothing was written.`);
      }
      const problem = partProblem(part);
      if (problem !== null) throw new Told(`${problem} Nothing was written.`);
      names.add(part);
      isNew = true;
    }
    parts.push(there ?? part);
  }
  const name = parts.join("/");
  if (isNew && name.length > MAX_NEW_PATH) {
    throw new Told(`"${name.slice(0, 120)}\u2026" is too long a path for a new file: ${MAX_NEW_PATH} characters at most, its folders included. Shorten it. Nothing was written.`);
  }
  return name;
}

/** Windows: a scanner holds a file it has just seen for a moment. It is tried again, for about a second. */
async function patient(work) {
  for (let wait = 20; ; wait *= 2) {
    try {
      return await work();
    } catch (error) {
      if (!WINDOWS || !HELD.has(error?.code) || wait > 640) throw error;
      await new Promise((resolve) => setTimeout(resolve, wait));
    }
  }
}

/** What went wrong, in words, for a path. */
async function why(error, name) {
  if (error instanceof Told) return error;
  if (error?.code === "ENOENT") return new Told(`There is no ${name} in the folder.`);
  if (error?.code === "EISDIR") return new Told(`${name} is a folder.`);
  if (error?.code === "ENOTDIR" || error?.code === "EEXIST") return new Told(`${name} would sit inside a file.`);
  if (HELD.has(error?.code)) {
    // What leads out of the folder can't be asked about.
    const stat = await fs.stat(path.join(ROOT, name)).catch(() => null);
    if (stat?.isDirectory()) return new Told(`${name} is a folder.`);
    if (stat && (stat.mode & 0o200) === 0) return new Told(`${name} is shut against changes. Open it with a command (chmod u+rw), or remove it.`);
    if (WINDOWS) return new Told(`Another program has ${name} open. End the command that uses it, then try again.`);
  }
  if (error?.code === "EPERM" || error?.code === "EACCES" || error?.code === "ELOOP") return new Told(`${name} leads out of the folder.`);
  return new Told(`${name}: ${String(error?.message ?? error).split("\n")[0].slice(0, 200)}`);
}

const size = (bytes) => (bytes < 1024 ? `${bytes} B` : bytes < 1024 * 1024 ? `${Math.round(bytes / 1024)} KB` : `${(bytes / 1024 / 1024).toFixed(1)} MB`);

const escaped = (text) => String(text ?? "").replace(/[&<>"]/g, (letter) => `&#${letter.charCodeAt(0)};`);

/** A page to start from. */
const STARTER = (name) => ({
  "package.json": `${JSON.stringify({ private: true, type: "module" }, null, 2)}\n`,
  "index.html": `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>${escaped(name)}</title>
    <link rel="stylesheet" href="./src/style.css" />
  </head>
  <body>
    <script type="module" src="./src/main.js"></script>
  </body>
</html>
`,
  "src/style.css": "* { box-sizing: border-box; }\nhtml, body { height: 100%; margin: 0; overflow: hidden; }\ncanvas { display: block; }\n",
  "src/main.js": "// The page starts here.\n",
});

/** The folder as it is worked in: its libraries linked, and a page to start
 *  from when it is empty. `kept`: the files that made what its frame shows, to
 *  say what was changed since. On Windows no program in the lock may make a
 *  link, nor always see where one leads (24H2): the app does both, once what
 *  else was in its place is gone (runnables.cjs). */
async function begin({ name, kept }) {
  await openRoot();
  const link = path.join(ROOT, "node_modules");
  if (WINDOWS) {
    const there = (await fs.readdir(ROOT, { withFileTypes: true })).find((entry) => entry.name.toLowerCase() === "node_modules");
    if (there && !there.isSymbolicLink()) await fs.rm(link, { recursive: true, force: true });
  } else {
    const there = await fs.readlink(link).catch(() => null);
    if (there === null || path.resolve(there) !== path.resolve(KIT)) {
      // Of a link only the link itself goes, never what it leads to.
      await fs.rm(link, { recursive: true, force: true });
      await fs.symlink(KIT, link);
    }
  }
  const before = await list();
  // A kept copy has no empty folders, and a script may count on these.
  for (const folder of ["public", "scripts", "src"]) await fs.mkdir(path.join(ROOT, folder), { recursive: true }).catch(() => undefined);
  if (before.files.length === 0) {
    for (const [file, text] of Object.entries(STARTER(name))) await fs.writeFile(path.join(ROOT, file), text);
  }
  return { ...(before.files.length > 0 ? before : await list()), ...(Array.isArray(kept) ? await compare({ kept }) : {}) };
}

/** A program of his may have shut the whole folder, also for himself. */
const openRoot = () => fs.chmod(ROOT, 0o700).catch(() => undefined);

/** What is in a folder of it. Null: it is shut. */
async function entriesOf(folder) {
  return fs.readdir(path.join(ROOT, folder), { withFileTypes: true }).catch((error) => {
    if (folder === "") throw error;
    return null;
  });
}

/** What differs from `kept` ({ path, bytes, sha256 }): changed, new or gone.
 *  How many, and the first ones by name. */
async function compare({ kept }) {
  await openRoot();
  const before = new Map(kept.map((file) => [file.path, file]));
  const changed = [];
  const looks = [];
  const walk = async (folder) => {
    const entries = await entriesOf(folder);
    if (entries === null) return void changed.push(`${folder}/`);
    for (const entry of entries) {
      const name = folder === "" ? entry.name : `${folder}/${entry.name}`;
      if (entry.name === "node_modules" || LEFT_OUT.test(entry.name)) continue;
      if (entry.isDirectory()) {
        await walk(name);
        continue;
      }
      const was = before.get(name);
      before.delete(name);
      if (was === undefined || !entry.isFile()) changed.push(name);
      else looks.push(was);
    }
  };
  await walk("");
  await Promise.all(Array.from({ length: AT_ONCE }, async () => {
    for (let one = looks.pop(); one !== undefined; one = looks.pop()) if (!(await same(path.join(ROOT, one.path), one))) changed.push(one.path);
  }));
  const all = [...changed, ...before.keys()].sort();
  return { changed: all.slice(0, MAX_CHANGED), count: all.length };
}

async function same(file, { bytes, sha256 }) {
  try {
    if ((await fs.stat(file)).size !== bytes) return false;
    return crypto.createHash("sha256").update(await fs.readFile(file)).digest("hex") === sha256;
  } catch {
    return false;
  }
}

async function list() {
  const files = [];
  let more = 0;
  const walk = async (folder) => {
    const entries = (await entriesOf(folder)) ?? [];
    for (const entry of entries.sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const name = folder === "" ? entry.name : `${folder}/${entry.name}`;
      if (entry.name === "node_modules" || LEFT_OUT.test(entry.name)) continue;
      if (entry.isDirectory()) await walk(name);
      else if (entry.isFile()) {
        // One that just went isn't there.
        const stat = files.length >= MAX_LISTED ? null : await fs.stat(path.join(ROOT, name)).catch(() => null);
        if (files.length >= MAX_LISTED) more += 1;
        else if (stat !== null) files.push({ path: name, bytes: stat.size });
      }
    }
  };
  await walk("");
  return { files, ...(more ? { more } : {}) };
}

async function readText(name) {
  const file = path.join(ROOT, name);
  const stat = await fs.stat(file);
  if (stat.isDirectory()) throw new Told(`${name} is a folder.`);
  if (stat.size > MAX_TEXT_BYTES) throw new Told(`${name} is ${size(stat.size)}: too big to read here. Read a part of it with a command.`);
  const bytes = await patient(() => fs.readFile(file));
  if (bytes.includes(0)) throw new Told(`${name} is not text (${size(stat.size)}).`);
  return bytes.toString("utf8");
}

async function read({ path: wanted, from, lines }) {
  const name = await thereAs(relative(wanted));
  try {
    if (PICTURE.test(name)) return await picture(name);
    // Windows' line ends aren't shown. `edit` finds the text without them, and keeps them.
    const all = (await readText(name)).split(/\r?\n/);
    const first = Math.min(Math.max(1, Math.floor(Number(from) || 1)), Math.max(1, all.length));
    const count = Math.max(1, Math.floor(Number(lines) || all.length));
    let text = "";
    let last = first - 1;
    for (let at = first; at <= Math.min(all.length, first + count - 1); at += 1) {
      const line = `${all[at - 1]}\n`;
      if (text.length + line.length > MAX_ANSWER && text !== "") break;
      text += line.slice(0, MAX_ANSWER);
      last = at;
    }
    return { path: name, text, from: first, to: last, lines: all.length };
  } catch (error) {
    throw await why(error, name);
  }
}

/** A picture of the folder, small enough to look at. */
async function picture(name) {
  const { default: sharp } = await import(pathToFileURL(createRequire(path.join(KIT, "x.js")).resolve("sharp")).href);
  const file = path.join(ROOT, name);
  const stat = await fs.stat(file);
  const image = sharp(await patient(() => fs.readFile(file)), { limitInputPixels: 100_000_000 });
  const { width, height, hasAlpha } = await image.metadata();
  let shown = image.resize({ width: PICTURE_SIDE, height: PICTURE_SIDE, fit: "inside", withoutEnlargement: true });
  if (hasAlpha) shown = shown.flatten({ background: "#808080" });
  const data = (await shown.jpeg({ quality: 82 }).toBuffer()).toString("base64");
  return { path: name, width, height, bytes: stat.size, ...(hasAlpha ? { alpha: true } : {}), picture: { mimeType: "image/jpeg", data } };
}

async function put(name, bytes) {
  try {
    await fs.mkdir(path.dirname(path.join(ROOT, name)), { recursive: true });
    await patient(() => fs.writeFile(path.join(ROOT, name), bytes));
  } catch (error) {
    throw await why(error, name);
  }
}

async function write({ files }) {
  if (!Array.isArray(files) || files.length === 0 || files.length > 40) throw new Told("Write between 1 and 40 files a call.");
  const wanted = files.map((file) => {
    if (typeof file?.content !== "string") throw new Told(`${file?.path ?? "A file"} has no content.`);
    return { name: relative(file.path), content: file.content };
  });
  // All of them are looked at before the first is written.
  for (const file of wanted) file.name = await placeFor(file.name);
  for (const { name, content } of wanted) await put(name, content);
  return { written: wanted.map(({ name, content }) => ({ path: name, lines: content.split("\n").length })) };
}

const lineEnds = (text) => text.split("\n").length - 1;

/** Texts are compared without Windows' line ends. Each line that isn't changed keeps its own, and a new one gets what most of the file's have. */
async function edit({ path: wanted, edits }) {
  const name = await thereAs(relative(wanted));
  if (!Array.isArray(edits) || edits.length === 0 || edits.length > 60) throw new Told("Give between 1 and 60 edits a call.");
  let text;
  try {
    text = await readText(name);
  } catch (error) {
    throw await why(error, name);
  }
  let ends = text.match(/\r?\n/g) ?? [];
  const usual = ends.filter((end) => end === "\r\n").length * 2 > ends.length ? "\r\n" : "\n";
  text = text.replaceAll("\r\n", "\n");
  edits.forEach((change, index) => {
    if (typeof change?.find !== "string" || change.find === "" || typeof change.replace !== "string") throw new Told(`Edit ${index + 1} needs the text to find and the text to put there.`);
    const [find, replace] = [change.find, change.replace].map((given) => given.replaceAll("\r\n", "\n"));
    const parts = text.split(find);
    const times = parts.length - 1;
    const start = JSON.stringify(find.slice(0, 80));
    if (times === 0) throw new Told(`Edit ${index + 1}: ${start} is not in ${name}. Nothing was changed. Read that part and copy it exactly.`);
    if (times > 1 && change.all !== true) throw new Told(`Edit ${index + 1}: ${start} is in ${name} ${times} times. Nothing was changed. Take more of the text around it, or set all to true.`);
    const [gone, come] = [find, replace].map((given) => lineEnds(given));
    const next = [];
    let at = 0;
    parts.forEach((part, nth) => {
      if (nth > 0) {
        at += gone;
        for (let line = 0; line < come; line += 1) next.push(usual);
      }
      for (const stop = at + lineEnds(part); at < stop; at += 1) next.push(ends[at]);
    });
    text = parts.join(replace);
    ends = next;
  });
  await put(name, text.split("\n").map((line, at) => line + (ends[at] ?? "")).join(""));
  return { path: name, edits: edits.length, lines: ends.length + 1 };
}

/** A file a page made while it was played (a baked texture, a model). */
async function save({ path: wanted, data }) {
  const asked = `public/${relative(String(wanted ?? "").replace(/^(?:\.?[\\/])*public[\\/]/, ""))}`;
  if (!SAVED.test(asked)) throw new Told(`${asked}: saveFile takes pictures, 3D models, sounds and data.`);
  const bytes = Buffer.from(String(data ?? ""), "base64");
  if (bytes.length > MAX_SAVED_BYTES) throw new Told(`${asked} is ${size(bytes.length)}: 40 MB a file at most.`);
  const name = await placeFor(asked);
  await put(name, bytes);
  return { path: name, bytes: bytes.length };
}

/** Where lines of the built code came from in the folder's own files. */
async function sources({ places }) {
  const maps = new Map();
  const found = [];
  // A map writes every path with "/", on Windows too.
  const [root, temp] = [ROOT, TEMP].map((folder) => (WINDOWS ? folder.replaceAll("\\", "/") : folder));
  // And on Windows a folder's name may be there in other capitals.
  const cased = (place) => (WINDOWS ? place.toLowerCase() : place);
  for (const place of Array.isArray(places) ? places.slice(0, 40) : []) {
    const file = path.posix.normalize(String(place?.file ?? ""));
    if (file.startsWith("..") || path.posix.isAbsolute(file)) {
      found.push(null);
      continue;
    }
    if (!maps.has(file)) {
      const text = await fs.readFile(path.join(TEMP, "out", `${file}.map`), "utf8").catch(() => null);
      maps.set(file, text === null ? null : new SourceMap(JSON.parse(text)));
    }
    const entry = maps.get(file)?.findEntry(Math.max(0, place.line - 1), Math.max(0, place.column - 1));
    if (!entry?.originalSource) {
      found.push(null);
      continue;
    }
    // A map names its sources from where the built file was written.
    const from = path.posix.join(path.posix.dirname(path.posix.join(temp, "out", file)), entry.originalSource);
    const at = cased(from).startsWith(`${cased(root)}/`) ? from.slice(root.length + 1) : unplaced(from.replace(/^.*\/node_modules\//, "node_modules/").replace(/^.*\/runnables\//, ""));
    found.push({ file: at, line: entry.originalLine + 1 });
  }
  return { places: found };
}

const JOBS = { begin, compare, list, read, write, edit, save, sources };

let request = "";
process.stdin.setEncoding("utf8");
for await (const chunk of process.stdin) request += chunk;
let answer;
try {
  const { op, ...fields } = JSON.parse(request);
  if (!Object.hasOwn(JOBS, op)) throw new Told("There is no such file job.");
  answer = { ok: true, ...(await JOBS[op](fields)) };
} catch (error) {
  answer = { ok: false, told: error instanceof Told, message: unplaced(error?.message ?? error).slice(0, 600) };
}
process.stdout.write(JSON.stringify(answer));
