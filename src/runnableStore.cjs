/* eslint-disable @typescript-eslint/no-require-imports */
// Where runnables live on this computer (contracts 35 and 36), in the app's data folder:
//
//   <data>/runnables/
//     bin/                       the app's `node` and its small programs
//     kit-<hash>/node_modules    the shared libraries (runnableKit.cjs)
//     things/<id>/thing.json     its name, its finished builds, whose frame it is and what its folder came from
//     things/<id>/work/          Bro's folder
//     things/<id>/tmp/           temporary files of its programs
//     things/<id>/builds/<b>/    finished files, never written again
//     things/<id>/works/<b>/     kept work: the working files that made a build, and
//     things/<id>/works/<b>.json   their list. It is written last: without it there is no kept work. `was` in it:
//                                  the name a file has everywhere else, where Windows can't have that one
//     things/<id>/left/<b>/      a `work` folder put aside, with work begun on that build and never finished:
//                                  a second one is `<b>-2`, and `none` is of a time when its frame showed no build
//
// `work`, `tmp` and `left/<b>` belong to Bro's programs, which may leave
// anything there, a link to somewhere else included. So this file makes,
// renames and removes those folders whole and never opens what is in them:
// that is the work of the small programs inside the lock (src/runnableBin/).
// What it reads and writes (`thing.json`, a finished build, kept work) sits
// where the lock lets no program of Bro's write.
//
// Whatever is made here is made whole under a `new-` name and renamed into its
// place; what goes is renamed to an `old-` name first, where no program of
// Bro's reaches it any more, and then removed. A crash leaves such a folder at
// worst, and `tidy` removes it at the next start.
//
// No Electron import: main hands in the folder.

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { renameFile } = require("./renameFile.cjs");

const fsp = fs.promises;

const RUNNABLES_DIR = "runnables";
const THING_VERSION = 1;
const ID = /^[a-z][a-z0-9]{23}$/;
const BUILD = /^[a-f0-9]{16}$/;
/** Finished builds kept: undo on the canvas goes back to an earlier one. */
const MAX_BUILDS = 12;
/** Twelve builds of thousands of files each. */
const MAX_THING_BYTES = 16 * 1024 * 1024;
const MAX_NAME = 80;
/** Copies of a frame it is remembered of which folder they got. */
const MAX_COPIES = 40;
/** Working files, the same limits as runnableBin/copy.mjs. */
const MAX_WORK_FILES = 5000;
const MAX_WORK_FILE_BYTES = 100 * 1024 * 1024;
const MAX_WORK_BYTES = 400 * 1024 * 1024;

const STRAY = /^(?:(?:new|old)-[a-f0-9]{12}(?:\.json)?|thing\.[a-f0-9]{8}\.tmp)$/;
const strayName = (kind) => `${kind}-${crypto.randomBytes(6).toString("hex")}`;

const validId = (id) => typeof id === "string" && ID.test(id);
const validBuild = (build) => typeof build === "string" && BUILD.test(build);

/** A new id: 24 letters and digits, a letter first, so it can be an address. */
function newId() {
  const letters = "abcdefghijklmnopqrstuvwxyz0123456789";
  let id = letters[crypto.randomInt(26)];
  while (id.length < 24) id += letters[crypto.randomInt(36)];
  return id;
}

function cleanName(name) {
  const text = typeof name === "string" ? name.replace(/[\u0000-\u001f\u007f]+/g, " ").replace(/\s+/g, " ").trim() : "";
  return text.slice(0, MAX_NAME) || "Untitled";
}

/** A finished file's name as the app keeps it (runnableBin/keep.mjs wrote it). */
const FILE = /^[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}(?:\/[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}){0,10}$/;

function validFiles(files) {
  return Array.isArray(files) && files.length > 0 && files.length <= 3000 && files.every((file) =>
    file && typeof file.path === "string" && FILE.test(file.path) && Number.isSafeInteger(file.bytes) && file.bytes >= 0 &&
    typeof file.sha256 === "string" && /^[a-f0-9]{64}$/.test(file.sha256));
}

/** What a system writes into a folder for itself, and the names Windows keeps for devices (both as in runnableBin/files.mjs). */
const LEFT_OUT = /^(?:\.DS_Store|Thumbs\.db|desktop\.ini)$/i;
const DEVICE = /^(?:con|prn|aux|nul|conin\$|conout\$|com[0-9\u00b9\u00b2\u00b3]|lpt[0-9\u00b9\u00b2\u00b3]) *(?:\.|$)/i;
const isLeftOut = (name) => name.split("/").some((part) => LEFT_OUT.test(part));

/**
 * Can a working file have this name on this system? The rules of
 * runnableBin/files.mjs (`relative`) and copy.mjs, for a list that comes from
 * somewhere else: it may lead nowhere but into its own folder. Windows takes
 * fewer names, and reads "a:b" as a hidden part of the file "a".
 *
 * It asks whether a file that is there can stay, not whether a new one should
 * be called this: that rule is stricter, the same everywhere, and only the
 * file tool's (files.mjs `placeFor`).
 */
function workName(name, platform = process.platform) {
  if (typeof name !== "string" || name === "" || name !== name.trim() || name.length > 240 || /[\u0000-\u001f\u007f\\]/.test(name)) return false;
  const parts = name.split("/");
  if (parts.length > 12 || parts.some((part) => part === "" || part === "." || part === ".." || part === ".DS_Store" || part.toLowerCase() === "node_modules")) return false;
  return platform !== "win32" || parts.every((part) => windowsPart(part) === part);
}

const validWork = (files, platform = process.platform) =>
  Array.isArray(files) && files.length > 0 && files.length <= MAX_WORK_FILES && files.every((file) =>
    file && workName(file.path, platform) && Number.isSafeInteger(file.bytes) && file.bytes >= 0 && typeof file.sha256 === "string" && /^[a-f0-9]{64}$/.test(file.sha256) &&
    (file.was === undefined || (workName(file.was, "darwin") && file.was.split("/").length === file.path.split("/").length)));

/** Two names one disk may take for the same file. */
const nameKey = (name) => name.normalize("NFC").toLowerCase();

// ------------------------------------------------- a Mac's names, on Windows

/** So long a path a design brings to Windows may be, and any new file's (files.mjs). Programs there stop at 259 characters for a whole
 *  one, and a kept version's folder takes up to 121 of them. */
const MAX_WINDOWS_PATH = 130;

/** A part of a path as Windows takes it: "_" for each sign it can't have, and before a device's name. */
function windowsPart(part) {
  const name = part.replace(/[<>:"|?*]/g, "_").replace(/[. ]+$/, (end) => "_".repeat(end.length));
  return DEVICE.test(name) ? `_${name}` : name;
}

/** The same, `most` letters long: the ending of a file stays, and so does the number of the second one with this name. */
function shortPart(part, isFile, nth, most) {
  const ending = (isFile && /(?<=.)\.[A-Za-z0-9]{1,12}$/.exec(part)?.[0]) || "";
  const tail = `${nth > 1 ? `-${nth}` : ""}${ending}`;
  const stem = part.slice(0, part.length - ending.length);
  const kept = stem.length + tail.length <= most ? stem : stem.slice(0, Math.max(2, most - tail.length)).replace(/[\ud800-\udbff]$/, "");
  return windowsPart(`${kept}${tail}`);
}

/**
 * What each of these working files is called on Windows. It depends on the
 * names alone, so one version of an app has the same names on every PC, the
 * second time it comes too. A folder is changed as a whole: what is in it
 * still finds the files beside it. In this order:
 *   a sign Windows can't have        what?.js → what_.js, "a." → "a_", con.js → _con.js
 *   two that are one file there      Main.js beside main.js → Main-2.js. The one in small letters keeps its name (index.html
 *                                    has to), and one that can stay goes before one that had to be changed
 *   too long a path                  its longest parts are cut, no more than it takes
 */
function windowsNames(names) {
  const top = { kids: new Map() };
  const lines = names.map((name) => {
    let at = top;
    return name.split("/").map((part) => {
      if (!at.kids.has(part)) at.kids.set(part, { part, to: part, most: Infinity, kids: new Map() });
      return (at = at.kids.get(part));
    });
  });
  // The two small sigmas of Greek have one capital, so they are one letter to Windows.
  const key = (name) => nameKey(name).replaceAll("\u03c2", "\u03c3");
  const isSmall = ({ part }) => (part === part.toLowerCase() ? 0 : 1);
  const name = ({ kids }) => {
    const taken = new Set();
    const numbers = new Map();
    const inOrder = [...kids.values()].sort((a, b) => isSmall(a) - isSmall(b) || (a.part < b.part ? -1 : 1));
    const changed = inOrder.filter((kid) => {
      if (kid.part.length > kid.most || windowsPart(kid.part) !== kid.part || taken.has(key(kid.part))) return true;
      taken.add(key(kid.part));
      kid.to = kid.part;
      return false;
    });
    for (const kid of changed) {
      const like = (nth) => shortPart(kid.part, kid.kids.size === 0, nth, kid.most);
      const first = key(like(1));
      let nth = numbers.get(first) ?? 1;
      while (taken.has(key(like(nth)))) nth += 1;
      numbers.set(first, nth + 1);
      kid.to = like(nth);
      taken.add(key(kid.to));
    }
    for (const kid of kids.values()) name(kid);
  };
  const pathOf = (line) => line.map(({ to }) => to).join("/");
  name(top);
  for (const most of [60, 40, 28, 20, 14, 10, 8]) {
    const long = lines.filter((line) => pathOf(line).length > MAX_WINDOWS_PATH);
    if (long.length === 0) break;
    for (const line of long) for (const part of line) part.most = most;
    name(top);
  }
  return lines.map(pathOf);
}

/** Which names a list has changed (`was`), a folder once and with a "/" at its end. For Bro, whose code may still use the old ones. */
function renamedIn(files) {
  const found = new Map();
  for (const { path: name, was = name } of files) {
    const [from, to] = [was, name].map((whole) => whole.split("/"));
    from.forEach((part, at) => {
      if (part === to[at]) return;
      const [old, now] = [from, to].map((parts) => `${parts.slice(0, at + 1).join("/")}${at + 1 < parts.length ? "/" : ""}`);
      found.set(old, now);
    });
  }
  return [...found].map(([from, to]) => ({ from, to })).sort((a, b) => (a.from < b.from ? -1 : 1));
}

/**
 * Working files that came from online, as this computer can have them:
 * `{ work }`, or `{ problem }` in words. Windows never refuses one for a name a
 * Mac could give it: the file gets another one, and `was` is its own.
 */
function workFor(work, platform = process.platform) {
  // An app from before these were left out may have kept some.
  let files = Array.isArray(work) ? work.filter((file) => typeof file?.path !== "string" || !isLeftOut(file.path)) : work;
  if (platform === "win32" && Array.isArray(files) && files.length <= MAX_WORK_FILES && files.every((file) => workName(file?.path, "darwin"))) {
    const names = windowsNames(files.map((file) => file.path));
    files = files.map(({ path: was, bytes }, at) => ({ path: names[at], bytes, ...(names[at] === was ? {} : { was }) }));
  }
  const problem = workProblem(files, platform);
  return problem === null ? { work: files } : { problem };
}

/** Why working files that came from online can't be taken, in words, or null. */
function workProblem(work, platform = process.platform) {
  if (!Array.isArray(work) || work.length === 0) return "There is nothing in these working files.";
  if (work.length > MAX_WORK_FILES) return `These are more than ${MAX_WORK_FILES} working files.`;
  const seen = new Set();
  let bytes = 0;
  for (const file of work) {
    if (!workName(file?.path, platform)) return `${JSON.stringify(String(file?.path).slice(0, 120))} is not a path inside the folder.`;
    if (!(file.bytes instanceof Uint8Array)) return `"${file.path}" has no content.`;
    if (file.bytes.byteLength > MAX_WORK_FILE_BYTES) return `"${file.path}" is more than 100 MB.`;
    bytes += file.bytes.byteLength;
    if (bytes > MAX_WORK_BYTES) return "These working files are more than 400 MB.";
    if (seen.has(nameKey(file.path))) return `"${file.path}" is there twice.`;
    seen.add(nameKey(file.path));
  }
  const folders = new Map();
  for (const { path: name } of work) {
    const parts = name.split("/");
    for (let at = 1; at < parts.length; at += 1) {
      const folder = parts.slice(0, at).join("/");
      const key = nameKey(folder);
      if (seen.has(key)) return `"${name}" would sit inside a file.`;
      // One folder on the disk, and then the files aren't where their list says.
      if ((folders.get(key) ?? folder) !== folder) return `The folders "${folders.get(key)}" and "${folder}" differ only in capitals.`;
      folders.set(key, folder);
    }
  }
  return null;
}

/** The frame a call names, or undefined: only its own two words. */
function cleanFrame(frame) {
  const word = (text) => typeof text === "string" && text !== "" && text.length <= 1000;
  return word(frame?.file) && word(frame?.layer) ? { file: frame.file, layer: frame.layer } : undefined;
}

const sameFrame = (a, b) => a.file === b.file && a.layer === b.layer;
/** The folder is that frame's, and the call is about another one. */
const isOthers = (own, frame) => own !== undefined && frame !== undefined && !sameFrame(own, frame);

const sameFiles = (a, b) => a.length === b.length && a.every((file, at) => file.path === b[at].path && file.sha256 === b[at].sha256);

const allBytes = (files) => files.reduce((sum, file) => sum + file.bytes, 0);
/** What a folder was at while its frame showed no build. */
const NONE = "none";
/** One put aside, by its name: the build, and which of its it is. */
const LEFT = /^([a-f0-9]{16}|none)(?:-(\d{1,6}))?$/;
const FRESH = /^(?:new-[a-f0-9]{12}|left\/(?:[a-f0-9]{16}|none)(?:-\d{1,6})?)$/;

const newestOf = (thing) => thing.builds.filter((build) => build.finished).at(-1);

/** Where the parts of a runnable are in its folder. */
const placeIn = (own) => ({
  own, work: path.join(own, "work"), temp: path.join(own, "tmp"), builds: path.join(own, "builds"),
  works: path.join(own, "works"), left: path.join(own, "left"), record: path.join(own, "thing.json"),
});

/** The last ones, the frame's own always among them. */
function lastOnes(list, nameOf, own) {
  const last = list.slice(-MAX_BUILDS);
  const shown = list.find((entry) => nameOf(entry) === own);
  return shown === undefined || last.includes(shown) ? last : [shown, ...last.slice(1)];
}

/** What a build is called: its files, so the same files are the same build. */
function buildIdOf(files) {
  const hash = crypto.createHash("sha256");
  for (const file of files) hash.update(`${file.path}\0${file.sha256}\n`);
  return hash.digest("hex").slice(0, 16);
}

/**
 * @param {{ folder: string, now?: () => number, platform?: string, unshut?: (place: string) => Promise<unknown>,
 *   shut?: (id: string, place: string) => Promise<unknown> }} options
 *   `folder`: the runnables' folder, a real path (the lock compares real ones).
 *   `unshut`: gives every folder in `place` back to the person, in a lock.
 *   `shut`: Windows, where a right goes along with a folder: takes Bro's on a folder that is put aside
 */
function createRunnableStore({ folder, now = Date.now, platform = process.platform, unshut, shut }) {
  /** Windows moves and removes nothing that somebody is just reading, a virus scanner say: it is tried again for a while. */
  const rename = (from, to) => renameFile(from, to, platform);
  const PATIENT = platform === "win32" ? { maxRetries: 6, retryDelay: 100 } : {};
  const things = path.join(folder, "things");
  const placeOf = (id) => {
    if (!validId(id)) throw new Error("not a runnable's id");
    return placeIn(path.join(things, id));
  };
  const known = new Map();
  /** The `new-` and `old-` names in use now: whatever else has one was left by a crash. */
  const making = new Set();
  /** How often a folder was put to other files since the app started. */
  const turns = new Map();
  /** Builds that are played to be finished: `<id>/<build>`. */
  const holding = new Set();

  async function writeThing(thing) {
    const { own, record } = placeOf(thing.id);
    const clean = Object.fromEntries(Object.entries(thing).filter(([, value]) => value !== undefined));
    await writeWhole(record, path.join(own, `thing.${crypto.randomBytes(4).toString("hex")}.tmp`), clean);
    known.set(thing.id, clean);
    return clean;
  }

  async function writeWhole(file, temp, value) {
    making.add(temp);
    try {
      await fsp.writeFile(temp, JSON.stringify(value), { flag: "wx", mode: 0o600 });
      await rename(temp, file);
    } finally {
      making.delete(temp);
    }
  }

  async function read(id) {
    if (!validId(id)) return null;
    if (known.has(id)) return known.get(id);
    const { record } = placeOf(id);
    try {
      const stat = await fsp.lstat(record);
      if (!stat.isFile() || stat.size > MAX_THING_BYTES) return null;
      const thing = JSON.parse(await fsp.readFile(record, "utf8"));
      if (thing?.version !== THING_VERSION || thing.id !== id || !Array.isArray(thing.builds)) return null;
      const builds = thing.builds.filter((build) => validBuild(build?.id) && validFiles(build.files));
      const clean = { version: THING_VERSION, id, name: cleanName(thing.name), madeAt: Number(thing.madeAt) || 0, builds, ...(await tiesOf(id, thing, builds)) };
      // Somebody else may have read it and changed it meanwhile.
      if (!known.has(id)) known.set(id, clean);
      return known.get(id);
    } catch {
      return null;
    }
  }

  /**
   * What ties the folder to a frame (contract 36):
   *   frame   the one frame it belongs to
   *   base    the build whose working files it came from, and which the frame was seen to show
   *   from    the build it really came from last, while that isn't `base`: one that was finished and not seen
   *           in the frame yet, or another version's, where those of `base` weren't kept
   *   works   whose working files are kept
   *   copies  the folders that copies of its frame got
   *   moving  it is being put to other files (`finishMove`)
   *   lost    an app from before all this wrote the record: which of the kept work the folder came from
   *           has to be found out by its files (runnables.cjs `mend`)
   */
  async function tiesOf(id, thing, builds) {
    const build = (value) => (validBuild(value) ? value : undefined);
    // Written by an app that knew none of this. It drops these fields and
    // touches nothing else, so what was kept before is still there. A newest
    // build whose files weren't kept is that app's own: the folder is at it.
    const older = !Array.isArray(thing.works);
    const works = older ? await worksOnDisk(id) : thing.works.filter((work) => validBuild(work?.build)).map((work) => ({ build: work.build, at: Number(work.at) || 0, bytes: Number(work.bytes) || 0 }));
    const base = build(thing.base);
    const newest = newestOf({ builds })?.id;
    const isLost = older && base === undefined && works.some((work) => work.build === newest);
    const from = older && base === undefined ? (isLost ? undefined : newest) : build(thing.from);
    const copies = (Array.isArray(thing.copies) ? thing.copies : []).filter((copy) => cleanFrame(copy) && validId(copy.id));
    const { moving } = thing;
    const moves = moving && typeof moving.fresh === "string" && FRESH.test(moving.fresh);
    const ties = {
      frame: cleanFrame(thing.frame), base, from: from === base ? undefined : from, works,
      copies: copies.length > 0 ? copies : undefined,
      moving: moves ? { fresh: moving.fresh, aside: moving.aside === NONE ? NONE : build(moving.aside), base: build(moving.base), from: build(moving.from) } : undefined,
      lost: isLost || thing.lost === true ? true : undefined,
    };
    return Object.fromEntries(Object.entries(ties).filter(([, value]) => value !== undefined));
  }

  async function worksOnDisk(id) {
    const { works } = placeOf(id);
    const found = [];
    for (const name of await fsp.readdir(works).catch(() => [])) {
      const build = name.slice(0, -".json".length);
      const files = name.endsWith(".json") && validBuild(build) ? await workOf(id, build) : null;
      if (files !== null) found.push({ build, at: (await fsp.stat(path.join(works, name))).mtimeMs, bytes: allBytes(files) });
    }
    return found.sort((a, b) => a.at - b.at).slice(-MAX_BUILDS);
  }

  /** One change of a runnable's record at a time. */
  const queues = new Map();
  function inTurn(id, work) {
    const mine = (queues.get(id) ?? Promise.resolve()).then(work, work);
    queues.set(id, mine.catch(() => undefined));
    return mine;
  }

  /** `next(thing)` as its record from now on. */
  const change = (id, next) => inTurn(id, async () => {
    const thing = await read(id);
    if (thing === null) throw new Error("no such runnable");
    return writeThing(next(thing));
  });

  // ------------------------------------------------- folders, made and removed

  const isFolder = (place) => fsp.lstat(place).then((stat) => stat.isDirectory(), () => false);

  async function openNew(parent) {
    await fsp.mkdir(parent, { recursive: true, mode: 0o700 });
    const fresh = path.join(parent, strayName("new"));
    making.add(fresh);
    await fsp.mkdir(fresh, { mode: 0o700 });
    return fresh;
  }

  /** Removes a folder that has a name, whatever is in it: out of reach of every program first. A program may have put a link there instead: that goes, never what it names. */
  async function remove(id, place) {
    if (!(await fsp.lstat(place).then(() => true, () => false))) return;
    const old = path.join(placeOf(id).own, strayName("old"));
    making.add(old);
    await rename(place, old);
    await wipe(old);
    making.delete(old);
  }

  /** A folder nobody reaches any more goes, also one in which a program of Bro's took everybody's rights away. */
  async function wipe(old) {
    const go = () => fsp.rm(old, { recursive: true, force: true, ...PATIENT });
    await go().catch(async () => {
      await unshut?.(old);
      await go();
    }).catch(() => undefined);
  }

  /** A `new-` folder nothing came of. One that got its place isn't there any more. */
  async function drop(fresh) {
    if (!/^new-[a-f0-9]{12}$/.test(path.basename(fresh))) return;
    await fsp.rm(fresh, { recursive: true, force: true, ...PATIENT }).catch(() => undefined);
    making.delete(fresh);
  }

  // ---------------------------------------------------------------- kept work

  /** The list `workFile` looked in last, by the names files have everywhere: a build's files are asked for one after the other. */
  let lastList = null;

  /** The list of a build's working files, or null: none are kept. */
  async function workOf(id, build) {
    if (!validId(id) || !validBuild(build)) return null;
    const { works } = placeOf(id);
    try {
      const list = path.join(works, `${build}.json`);
      const stat = await fsp.lstat(list);
      if (!stat.isFile() || stat.size > MAX_THING_BYTES || !(await isFolder(path.join(works, build)))) return null;
      const files = JSON.parse(await fsp.readFile(list, "utf8"));
      // One made before these were left out names some: no copy of it has them.
      return validWork(files, platform) ? files.filter((file) => !isLeftOut(file.path)) : null;
    } catch {
      return null;
    }
  }

  /** `fresh` becomes the kept work of `build`. The old list goes first and the new one comes last: between the two there is none. It is written before that, so a full disk ends it while the old work is whole. */
  async function putWork(id, build, fresh, files) {
    if (!validBuild(build) || !validWork(files, platform)) throw new Error("these can't be kept");
    const { works } = placeOf(id);
    const before = await workOf(id, build);
    if (before !== null && sameFiles(before, files)) return drop(fresh);
    const list = path.join(works, `${build}.json`);
    const next = path.join(works, `${strayName("new")}.json`);
    making.add(next);
    try {
      await fsp.writeFile(next, JSON.stringify(files), { flag: "wx", mode: 0o600 });
      lastList = null;
      await fsp.rm(list, { force: true });
      await remove(id, path.join(works, build));
      await rename(fresh, path.join(works, build));
      making.delete(fresh);
      await rename(next, list);
    } finally {
      await fsp.rm(next, { force: true }).catch(() => undefined);
      making.delete(next);
    }
  }

  /** The record with this work in it, the newest. */
  function withWork(thing, build, files) {
    const works = [...thing.works.filter((work) => work.build !== build), { build, at: now(), bytes: allBytes(files) }];
    return { ...thing, works: lastOnes(works, (work) => work.build, thing.base) };
  }

  /** What the record names no more goes. `left` stays while its version's work or build is there. */
  async function dropUnnamed(id, before, after) {
    const { builds, works, left } = placeOf(id);
    lastList = null;
    const kept = new Set([...after.works.map((work) => work.build), after.moving?.aside, after.moving?.base]);
    const built = new Set(after.builds.map((build) => build.id));
    for (const { id: build } of before.builds) if (!built.has(build)) await remove(id, path.join(builds, build)).catch(() => undefined);
    for (const name of await fsp.readdir(works).catch(() => [])) {
      const build = name.slice(0, 16);
      if (!validBuild(build) || kept.has(build)) continue;
      if (name.endsWith(".json")) await fsp.rm(path.join(works, name), { force: true }).catch(() => undefined);
      else await remove(id, path.join(works, name)).catch(() => undefined);
    }
    const dropped = new Set(before.works.filter((work) => !kept.has(work.build)).map((work) => work.build));
    for (const name of await fsp.readdir(left).catch(() => [])) {
      const build = LEFT.exec(name)?.[1];
      if (build !== NONE && (dropped.has(build) || (!kept.has(build) && !built.has(build)))) await remove(id, path.join(left, name)).catch(() => undefined);
    }
  }

  /** The folders put aside of a build, the newest last: `{ name, nth }`. */
  async function asideOf(id, build) {
    const found = (await fsp.readdir(placeOf(id).left).catch(() => []))
      .map((name) => ({ name, parts: LEFT.exec(name) }))
      .filter(({ parts }) => parts?.[1] === build)
      .map(({ name, parts }) => ({ name, nth: Number(parts[2] ?? 1) }));
    return found.sort((a, b) => a.nth - b.nth);
  }

  // ---------------------------------------------------- the folder's own files

  /**
   * The one place that puts a folder to other files. What is to be done is
   * written down before (`moving`), so that a crash or a quit between two steps
   * is gone on with (`finishMove`), and nobody takes a folder half way for a
   * whole one. `ready` runs before it counts as done.
   *
   * @param {{ fresh: string, aside?: string, base?: string, from?: string, frame?: object }} to `fresh`: the
   *   new folder, whole, or one of `leftOf`. `aside`: the build whose begun work is in the old one, or `NONE`;
   *   without it, that goes
   */
  async function replaceFolder(id, { frame, fresh, aside, base, from }, ready) {
    const place = placeOf(id);
    const name = path.dirname(fresh) === place.left ? `left/${path.basename(fresh)}` : path.basename(fresh);
    await change(id, (thing) => ({ ...thing, frame: thing.frame ?? frame, moving: { fresh: name, aside, base, from } }));
    try {
      return await finishMove(id, ready);
    } catch (error) {
      // Nothing was moved (on Windows a file in use holds its folder): as if it was never asked.
      if ((await isFolder(place.work)) && (await isFolder(fresh))) await change(id, (thing) => ({ ...thing, moving: undefined }));
      throw error;
    }
  }

  async function finishMove(id, ready) {
    const to = (await read(id))?.moving;
    if (to === undefined) return null;
    const { own, work, left } = placeOf(id);
    const fresh = path.join(own, ...to.fresh.split("/"));
    if (await isFolder(fresh)) {
      if ((await isFolder(work)) && to.aside !== undefined) {
        await fsp.mkdir(left, { recursive: true, mode: 0o700 });
        // One that can't take all of it back goes on: a program could leave a file nobody may open, and Revert would never work again.
        // What Bro could still reach there is older work of this same app.
        await shut?.(id, work);
        // Beside one that is there already: that was begun by Bro too.
        const last = (await asideOf(id, to.aside)).at(-1);
        await rename(work, path.join(left, last === undefined ? to.aside : `${to.aside}-${last.nth + 1}`));
      } else await remove(id, work);
      await rename(fresh, work);
      making.delete(fresh);
    }
    turns.set(id, (turns.get(id) ?? 0) + 1);
    if (!(await isFolder(work))) {
      // Somebody removed both. It holds nothing now, and `open` makes it again.
      await change(id, (thing) => ({ ...thing, base: undefined, from: undefined, moving: undefined }));
      return null;
    }
    const answer = await ready();
    if (answer.ok) await change(id, (thing) => ({ ...thing, base: to.base, from: to.from, moving: undefined, lost: undefined }));
    return answer;
  }

  return {
    folder,
    bin: path.join(folder, "bin"),
    placeOf,
    read,
    workOf,
    finishMove,
    replaceFolder,
    dropFresh: drop,

    /** Goes up each time the folder is put to other files: what was begun before that is over. */
    turnOf: (id) => turns.get(id) ?? 0,

    /** Is the folder itself there? */
    there: (id) => isFolder(placeOf(id).work),

    /** Begun work of that build that was put aside, the newest; `NONE`: of the time without one. Or null. */
    async leftOf(id, build) {
      const last = (await asideOf(id, build)).at(-1);
      return last === undefined ? null : path.join(placeOf(id).left, last.name);
    },

    /** Whose files the folder came from: `base`, or `from` where nothing of `base` was kept. */
    async heldBy({ id, base, from }) {
      return from === undefined || (base !== undefined && (await workOf(id, base)) !== null) ? base : from;
    },

    /**
     * May a call that says this of its frame work in the folder? The record, or
     * null: the folder is another frame's, not at what the frame shows, or gone.
     * The first call of all makes the folder its frame's. Calls hear it in the
     * order they asked, so none overtakes the one before it.
     */
    seen(id, { frame, build }) {
      return inTurn(id, async () => {
        const thing = await read(id);
        if (thing === null || thing.moving !== undefined || isOthers(thing.frame, frame) || !(await isFolder(placeOf(id).work))) return null;
        // Not seen before: it is what the folder came from last, or it isn't here.
        const first = thing.base === undefined && build !== undefined && thing.from === build;
        if (build !== thing.base && !first) return null;
        const claims = thing.frame === undefined && frame !== undefined;
        if (!first && !claims) return thing;
        return writeThing({ ...thing, ...(claims ? { frame } : {}), ...(first ? { base: build, from: undefined } : {}) });
      });
    },

    /** The frame shows `build` now, which this folder made and still holds. False: it was put to other files since. */
    shown(id, build, frame) {
      return inTurn(id, async () => {
        const thing = await read(id);
        if (thing === null || isOthers(thing.frame, frame) || (build !== thing.base && build !== thing.from)) return false;
        const from = build === thing.from ? undefined : thing.from;
        if (thing.base !== build || (thing.frame === undefined && frame !== undefined)) await writeThing({ ...thing, frame: thing.frame ?? frame, base: build, from });
        return true;
      });
    },

    /** The folder stays, and this is what it is tied to now. */
    settle: (id, { frame, base, from }) => change(id, (thing) => ({ ...thing, frame: thing.frame ?? frame, base, from: from === base ? undefined : from, lost: undefined })),

    /** An empty folder for the work of a build, or for the next `work` of a runnable. */
    openWork: (id) => openNew(placeOf(id).works),
    openFolder: (id) => openNew(placeOf(id).own),

    /** The working files in `fresh` (a folder of `openWork`) made `build`. */
    keepWork(id, build, fresh, files) {
      return inTurn(id, async () => {
        const thing = await read(id);
        if (thing === null) throw new Error("no such runnable");
        await putWork(id, build, fresh, files);
        await dropUnnamed(id, thing, await writeThing(withWork(thing, build, files)));
      });
    },

    /** They turned out not to be whole. */
    async forgetWork(id, build) {
      lastList = null;
      await fsp.rm(path.join(placeOf(id).works, `${build}.json`), { force: true });
      await change(id, (thing) => ({ ...thing, works: thing.works.filter((work) => work.build !== build) }));
    },

    /** A kept working file by the name it has everywhere (`was`), or null: only what the list names. */
    async workFile(id, build, name) {
      const key = `${id}/${build}`;
      let list = lastList;
      if (list?.key !== key) lastList = list = { key, names: new Map((await workOf(id, build))?.map((file) => [file.was ?? file.path, file.path])) };
      return list.names.has(name) ? path.join(placeOf(id).works, build, ...list.names.get(name).split("/")) : null;
    },

    /** Working files from online, as `workFor` gave them, into a new folder of ours; their list. */
    async writeWork(folder, work) {
      const files = [];
      for (const { path: name, bytes, was } of work) {
        const file = path.join(folder, ...name.split("/"));
        await fsp.mkdir(path.dirname(file), { recursive: true, mode: 0o700 });
        await fsp.writeFile(file, bytes, { flag: "wx", mode: 0o600 });
        files.push({ path: name, bytes: bytes.byteLength, sha256: crypto.createHash("sha256").update(bytes).digest("hex"), ...(was === undefined ? {} : { was }) });
      }
      return files.sort((a, b) => (a.path < b.path ? -1 : 1));
    },

    // ----------------------------------------------- one for a frame of its own

    /** A runnable that is filled before it has a name: nothing finds it until `settleThing`. */
    async openThing() {
      const own = await openNew(things);
      const place = placeIn(own);
      for (const folder of [place.work, path.join(place.temp, "home"), place.builds, place.works]) await fsp.mkdir(folder, { recursive: true, mode: 0o700 });
      return place;
    },

    /** It gets its place whole. `files`: the list of its kept work, already in `works/<base>`. */
    async settleThing(place, { id = newId(), name, frame, base, files }) {
      const target = placeOf(id).own;
      if (base !== undefined) await writeWhole(path.join(place.works, `${base}.json`), path.join(place.works, `${strayName("new")}.json`), files);
      const thing = { version: THING_VERSION, id, name: cleanName(name), madeAt: now(), builds: [], works: [], frame, base };
      const whole = base === undefined ? thing : withWork(thing, base, files);
      await writeWhole(place.record, path.join(place.own, "thing.00000000.tmp"), whole);
      // One of that name whose record can't be read: it stays, out of the way.
      if (await isFolder(target)) await rename(target, path.join(things, `unread-${id}-${crypto.randomBytes(4).toString("hex")}`));
      await rename(place.own, target);
      making.delete(place.own);
      known.delete(id);
      return read(id);
    },

    /** The folder goes from one frame to another, unless it is somebody else's by now. */
    handOver: (id, from, frame) => change(id, (thing) => (thing.frame !== undefined && sameFrame(thing.frame, from) ? { ...thing, frame } : thing)),

    /** The folder a copy of its frame got, to find it again: undo gives the copy its first id back. */
    copyOf: (thing, frame) => thing.copies?.find((copy) => frame !== undefined && sameFrame(copy, frame))?.id,
    noteCopy: (id, frame, copy) =>
      change(id, (thing) => ({ ...thing, copies: [...(thing.copies ?? []).filter((other) => !sameFrame(other, frame)), { ...frame, id: copy }].slice(-MAX_COPIES) })),

    /** At the app's start: what a crash left half made or half removed. */
    async tidy() {
      const clean = async (folder, spared) => {
        for (const name of await fsp.readdir(folder).catch(() => [])) {
          const place = path.join(folder, name);
          if (!STRAY.test(name) || making.has(place) || spared === name) continue;
          await wipe(place);
        }
      };
      await clean(things);
      for (const id of await fsp.readdir(things).catch(() => [])) {
        if (!validId(id)) continue;
        const { own, builds, works } = placeOf(id);
        // A folder still on its way to its place is gone on with at the next use.
        const names = await fsp.readdir(own).catch(() => []);
        if (names.some((name) => STRAY.test(name))) await clean(own, (await read(id))?.moving?.fresh);
        await clean(builds);
        await clean(works);
        // A crash came between a build and its record. In its turn: one may be made right now.
        await inTurn(id, async () => {
          const thing = await read(id);
          if (thing === null) return;
          const named = new Set(thing.builds.map((build) => build.id));
          for (const name of await fsp.readdir(builds).catch(() => [])) if (validBuild(name) && !named.has(name)) await remove(id, path.join(builds, name)).catch(() => undefined);
        });
      }
    },

    async create(name) {
      const thing = { version: THING_VERSION, id: newId(), name: cleanName(name), madeAt: now(), builds: [], works: [] };
      const place = placeOf(thing.id);
      await fsp.mkdir(place.work, { recursive: true, mode: 0o700 });
      await fsp.mkdir(path.join(place.temp, "home"), { recursive: true, mode: 0o700 });
      await fsp.mkdir(place.builds, { mode: 0o700 });
      return writeThing(thing);
    },

    /** An empty folder for the next build's files, beside the finished ones. */
    openBuild: (id) => openNew(placeOf(id).builds),

    /**
     * The files in `fresh` become a build. `finished`: a layer shows it, so it
     * is kept; one only played goes when the next comes, unless it is `held`:
     * played to be finished, until `keepFinished` or `letGo`.
     */
    keepBuild(id, fresh, { files, pages, finished, held = false }) {
      return inTurn(id, async () => {
        const thing = await read(id);
        if (thing === null || !validFiles(files)) throw new Error("no such runnable");
        const { builds } = placeOf(id);
        const build = buildIdOf(files);
        const target = path.join(builds, build);
        const before = thing.builds.find((entry) => entry.id === build);
        if (before) await drop(fresh);
        else {
          await fsp.rm(target, { recursive: true, force: true, ...PATIENT });
          await rename(fresh, target);
          making.delete(fresh);
        }
        if (held) holding.add(`${id}/${build}`);
        const entry = { id: build, at: now(), files, pages, finished: finished === true || before?.finished === true };
        const all = [...thing.builds.filter((other) => other.id !== build), entry];
        const done = lastOnes(all.filter((other) => other.finished), (other) => other.id, thing.base);
        const kept = all.filter((other) => done.includes(other) || other === entry || holding.has(`${id}/${other.id}`));
        await dropUnnamed(id, thing, await writeThing({ ...thing, builds: kept }));
        return entry;
      });
    },

    /**
     * It played, so it is finished: the build stays, and with it the working
     * files in `fresh` that made it. The frame doesn't show it yet, so `base`
     * stays too. `turn`: the folder's, when it was built.
     */
    keepFinished(id, build, { fresh, files, turn }) {
      return inTurn(id, async () => {
        const thing = await read(id);
        const entry = thing?.builds.find((other) => other.id === build);
        if (entry === undefined) throw new Error("no such build");
        await putWork(id, build, fresh, files);
        const done = [...thing.builds.filter((other) => other.id !== build), { ...entry, finished: true }];
        const last = lastOnes(done.filter((other) => other.finished), (other) => other.id, thing.base);
        const here = turn === (turns.get(id) ?? 0);
        const from = !here ? thing.from : build === thing.base ? undefined : build;
        const next = { ...withWork(thing, build, files), builds: done.filter((other) => last.includes(other) || holding.has(`${id}/${other.id}`)), from, ...(here ? { lost: undefined } : {}) };
        await dropUnnamed(id, thing, await writeThing(next));
      });
    },

    letGo: (id, build) => void holding.delete(`${id}/${build}`),

    /** The build a layer asks for, or the newest finished one when it is gone. */
    async buildFor(id, wanted) {
      const thing = await read(id);
      if (thing === null) return null;
      return thing.builds.find((build) => build.id === wanted) ?? newestOf(thing) ?? null;
    },

    /** A finished file by its address, or null: only what the record names. */
    async fileOf(id, buildId, name) {
      const thing = await read(id);
      const build = thing?.builds.find((entry) => entry.id === buildId);
      const file = build?.files.find((entry) => entry.path === name);
      return file ? { file: path.join(placeOf(id).builds, build.id, ...file.path.split("/")), bytes: file.bytes, sha256: file.sha256 } : null;
    },
  };
}

module.exports = {
  MAX_BUILDS, NONE, RUNNABLES_DIR, buildIdOf, cleanFrame, cleanName, createRunnableStore, isOthers, newestOf, renamedIn, sameFiles, validBuild, validFiles, validId,
  validWork, windowsNames, workFor, workName, workProblem,
};
