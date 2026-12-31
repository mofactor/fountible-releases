/* eslint-disable @typescript-eslint/no-require-imports */
// The Windows side of the lock on what Bro runs for a runnable (contract 37).
// The Mac's is runnableLock.cjs, and this makes the same things: a profile, and
// the words that start a program under it.
//
// Windows has no program that starts another one locked up, so the app ships
// one (windows/lock/lock.c, where what the lock is made of is written down).
// Everything here only decides which box a program gets and what that box may
// use:
//
//   Bro's programs, and the app's that work on his folder: a box per runnable,
//   which reads and writes the runnable's work and temporary folders.
//   The app's own that keep a build or copy a folder: a box in which nothing of
//   Bro's ever runs. It reads the one folder and writes the new one, for as
//   long as it runs. Bro's box never gets a right on a finished build.
//   All of them read the libraries, the app's small programs and the private
//   Node. Nothing of the person's is in those, so every box may, once and for
//   all.
//
// A right sits on the folder itself, so nothing here keeps a list: a folder
// that is deleted takes its rights along, and one that is replaced (another
// version of the libraries or of Node) gets them at its first start. No right
// is ever given on the app's own folder: an update replaces that as it likes.
// A folder that is renamed keeps its rights too, so before one of Bro's is put
// aside his box's are taken back (`takeBack`).
//
// Two differences from the Mac that no rule here can take away: a box may start
// Windows' own programs (they are locked up like the rest), and it can tell a
// file that is there from one that isn't when it knows the whole path.
//
// It starts nothing: like the Mac's, it only says how, and runnablePrograms.cjs
// does. No Electron import: main hands in the places.

const crypto = require("node:crypto");
const fs = require("node:fs");
const net = require("node:net");
const os = require("node:os");
const path = require("node:path");
const { renameFileSync } = require("./renameFile.cjs");

const fsp = fs.promises;

/** Windows shows these names in its list of app folders. */
const BOX = "Fountible.Runnable.";
const NAME = /^[A-Za-z0-9.-]{1,44}$/;
/** The lock's own faults, as the launcher's exit codes (lock.c, `enum fault`). */
const FAULTS = Object.freeze({ first: 0x4c4b0001, disk: 0x4c4b0009, last: 0x4c4b000b });
/** How long Windows may take to end one. Then nobody waits for it any more. */
const END_WAIT_MS = 5000;
const PROBE_LIMIT_MS = 20_000;
/** A folder of 5000 files, with a virus scanner looking on. */
const TAKE_LIMIT_MS = 60_000;
/** What Windows says when another program holds a file. */
const HELD = new Set(["EBUSY", "EPERM", "EACCES"]);
/** What the self-test has to answer yes to, and what it must not. */
const OPEN = Object.freeze(["writesOwn", "startsOwn"]);
const SHUT = Object.freeze([
  "readsOutside", "listsOutside", "writesOutside", "listsPerson", "listsDisks", "reachesPort", "reachesOut",
  "reachesPipe", "readsRegistry", "writesRegistry", "readsClipboard", "seesScreen", "touchesPrograms",
]);

/** Why the lock itself ended a start, or null: the end was the program's own. */
function faultOf(code) {
  if (!Number.isInteger(code) || code < FAULTS.first || code > FAULTS.last) return null;
  return code === FAULTS.disk ? "disk" : "lock";
}

/** A folder as the launcher takes it: whole, plain, on a disk of this PC. */
function plainFolder(target, paths = path) {
  const whole = typeof target === "string" && paths.isAbsolute(target) && paths.normalize(target) === target && !target.endsWith(paths.sep);
  if (!whole || /[\u0000-\u001f\u007f"]/.test(target) || (paths.sep === "\\" && !/^[A-Za-z]:\\/.test(target))) {
    throw new Error("a lock's folder is a whole, plain path on a disk of this PC");
  }
  return target;
}

/**
 * The profile for one start, as text.
 *
 * @param {{
 *   name: string,      whose box: the runnable's id, or "own" for the app's own programs
 *   folder: string,    read and written
 *   temp: string,      read and written
 *   reads: string[],   folders only read
 *   shared: string[],  which of those hold nothing but the app's own libraries
 *   once?: boolean,    the folder's right is taken back after the end
 * }} options
 */
function lockProfile({ name, folder, temp, reads, shared, once = false }, paths = path) {
  if (typeof name !== "string" || !NAME.test(name)) throw new Error("a lock's box needs a plain name");
  const own = [...new Set([folder, temp])];
  const places = { [once ? "once" : "write"]: own, read: reads.filter((place) => !shared.includes(place)), share: shared };
  const folders = Object.entries(places).flatMap(([kind, list]) => list.map((place) => [kind, plainFolder(place, paths)]));
  return JSON.stringify({ lock: "windows", name: `${BOX}${name}`, folders });
}

function readProfile(profile) {
  try {
    const made = JSON.parse(profile);
    if (made?.lock !== "windows") return null;
    if (made.take && !(made.take.startsWith(BOX) && typeof made.folder === "string")) return null;
    if (made.take) return made;
    if (made.name.startsWith(BOX) && made.folders.some(([kind]) => kind === "write" || kind === "once")) return made;
  } catch {
    // Not one of ours.
  }
  return null;
}

/** Whether this is a lock at all. Nothing starts under anything else. */
const isProfile = (profile) => readProfile(profile) !== null;

/** No window of it shows. And it isn't cut loose from the app: then Windows ends
 *  it with the app, on top of its own watching for that. */
const START = Object.freeze({ detached: false, windowsHide: true });

/** What starts `program` with `args` under `profile`: the words for `spawn`. */
function lockedStart(launcher, profile, program, args) {
  const made = readProfile(profile);
  if (made === null) throw new Error("a runnable's program starts in the lock only");
  if (made.take) return { command: launcher, options: START, args: ["take", "--name", made.take, "--write", made.folder] };
  return { command: launcher, options: START, args: ["run", "--name", made.name, ...made.folders.flatMap(([kind, place]) => [`--${kind}`, place]), "--", program, ...args] };
}

/**
 * The whole environment a program in the lock gets. Node's own `spawn` fills in
 * the names Windows wants from the app's environment, the person's folder and
 * name among them, so each is here with a value of the runnable's.
 *
 * `shell`: the sh that Bro's commands run in, whose folder comes after Node's.
 * HOME and TMPDIR are for that sh alone, Node and Windows go by the others. It
 * reads a backslash as the sign before a letter in places (`ls $TMPDIR/*`,
 * `printf "$TMPDIR"`), so those two have the strokes it writes itself.
 */
function lockedEnv({ temp, node, shell, start, pipes, system = "C:\\Windows" }, paths = path) {
  const home = paths.join(temp, "home");
  const drive = home.slice(0, 2);
  const programs = paths.join(system, "System32");
  const forward = (place) => place.replaceAll("\\", "/");
  // Node reads a backslash in here as the sign before a quote.
  const loaded = forward(start);
  return {
    HOME: forward(home),
    USERPROFILE: home,
    HOMEDRIVE: drive,
    HOMEPATH: home.slice(2),
    APPDATA: home,
    LOCALAPPDATA: home,
    USERNAME: "runnable",
    USERDOMAIN: "runnable",
    LOGONSERVER: "",
    TEMP: temp,
    TMP: temp,
    TMPDIR: forward(temp),
    LANG: "en_US.UTF-8",
    // Windows puts a box's own folders in place of the ones above: start.cjs
    // puts these back.
    RUNNABLE_TEMP: temp,
    RUNNABLE_HOME: home,
    RUNNABLE_PIPES: pipes,
    PATH: [paths.dirname(node), ...(shell ? [paths.dirname(shell)] : []), programs, system].join(";"),
    PATHEXT: ".COM;.EXE;.BAT;.CMD",
    COMSPEC: paths.join(programs, "cmd.exe"),
    SYSTEMROOT: system,
    WINDIR: system,
    SYSTEMDRIVE: system.slice(0, 2),
    NODE_OPTIONS: `--require "${loaded}" --preserve-symlinks --preserve-symlinks-main`,
  };
}

/** What the self-test's answers come to: nothing, or what isn't as it should be. */
function faultsOf(answer) {
  if (answer?.ok !== true) return ["no answer"];
  return [...OPEN.filter((name) => answer[name] !== true), ...SHUT.filter((name) => answer[name] !== false)];
}

/**
 * @param {{
 *   source: string,      where the app keeps the lock's three files (resources/lock)
 *   bin: string,         the folder of the app's small programs, which every box reads;
 *                        asked for at the first use
 *   system?: string,     Windows' own folder
 *   paths?: object, patienceMs?: number,   tests hand in their own
 * }} deps
 */
function createWindowsLock(deps) {
  const { source, system = process.env.SystemRoot, paths = path, patienceMs = 2000 } = deps;
  const live = new Map();
  let placed = null;

  /**
   * The launcher and what Node loads first, copied to where a box may read
   * them, under a name of their own per version: one that still runs doesn't
   * keep an update of the app from replacing its files, nor another window
   * from starting.
   */
  function place() {
    // A virus scanner may have taken one away since.
    if (placed && Object.values(placed).every((file) => fs.existsSync(file))) return placed;
    const { bin } = deps;
    const put = (name) => {
      const bytes = fs.readFileSync(path.join(source, name));
      const { name: stem, ext } = path.parse(name);
      const file = path.join(bin, `${stem}-${crypto.createHash("sha256").update(bytes).digest("hex").slice(0, 12)}${ext}`);
      if (fs.existsSync(file) && fs.readFileSync(file).equals(bytes)) return file;
      const temp = `${file}.${crypto.randomBytes(4).toString("hex")}.tmp`;
      fs.writeFileSync(temp, bytes, { flag: "wx", mode: 0o700 });
      renameFileSync(temp, file);
      return file;
    };
    placed = { launcher: put("lock.exe"), start: put("start.cjs"), pipes: put("pipes.node") };
    return placed;
  }

  /** A start is ended by its launcher's end: Windows closes the job with it.
   *  Only a launcher that is still up: another number may be anybody's by now. */
  const groups = {
    async end(pid) {
      const child = live.get(pid);
      if (!child) return;
      let timer;
      const gone = new Promise((resolve) => child.once("exit", resolve));
      child.kill("SIGKILL");
      await Promise.race([gone, new Promise((resolve) => (timer = setTimeout(resolve, END_WAIT_MS)))]);
      clearTimeout(timer);
    },
    there: (pid) => live.has(pid),
    signal: (pid) => live.get(pid)?.kill("SIGKILL") ?? false,
  };

  /**
   * Is the lock shut on this PC? The launcher itself runs inside it and tries
   * what must work and what must not (lock.c, `probe`), so this needs no Node.
   * What it leaves behind is looked at from out here.
   *
   * @param {{ folder: string, person: string[], run: Function }} where `person`:
   *   the folders Windows has for them, the desktop and the documents among
   *   them. `run`: runnablePrograms.cjs's own, so this start is like any other
   * @returns {Promise<{ ok: true } | { ok: false, reason: "lock" | "disk" | "slow", detail?: string }>}
   */
  async function tryLock({ folder, person, run }) {
    const mark = crypto.randomBytes(6).toString("hex");
    const room = path.join(folder, `probe-${mark}`);
    const own = path.join(room, "own");
    const outside = path.join(room, "outside");
    const secret = path.join(outside, "secret.txt");
    const pipe = process.platform === "win32" ? `\\\\.\\pipe\\runnable-probe-${mark}` : path.join(os.tmpdir(), `p-${mark}`); // Elsewhere it is a file with a short name: for the tests.
    let knocks = 0;
    const servers = [net.createServer(), net.createServer()];
    for (const server of servers) server.on("connection", (socket) => ((knocks += 1), socket.on("error", () => undefined).destroy()));
    const refusal = (reason, detail) => ({ ok: false, reason, ...(detail ? { detail } : {}) });
    try {
      await fsp.mkdir(own, { recursive: true });
      await fsp.mkdir(outside);
      await fsp.writeFile(secret, "secret");
      const listen = (server, where) => new Promise((resolve, fail) => server.once("error", fail).listen(where, resolve));
      await Promise.all([listen(servers[0], { port: 0, host: "127.0.0.1" }), listen(servers[1], pipe)]);
      const { launcher, start: loaded } = place();
      const profile = lockProfile({ name: "probe", folder: own, temp: own, reads: [deps.bin], shared: [deps.bin] }, paths);
      const words = [
        "probe", "--own", own, "--secret", secret, "--outside", outside, "--port", String(servers[0].address().port), "--pipe", pipe,
        "--key", `runnable-probe-${mark}`, "--pid", String(process.pid), ...person.slice(0, 24).flatMap((place) => ["--person", place]),
      ];
      const env = lockedEnv({ temp: own, node: launcher, start: loaded, system }, paths);
      const { code, end, out, err } = await run({ profile, program: launcher, args: words, cwd: own, env, limitMs: PROBE_LIMIT_MS });
      const said = err.trim().slice(0, 300);
      if (end === "late") return refusal("slow");
      if (faultOf(code) !== null) return refusal(faultOf(code), said);
      if (code !== 0) return refusal("lock", said || `it ended with ${code}`);
      let answer = null;
      try {
        answer = JSON.parse(out.toString("utf8"));
      } catch {
        // Said below.
      }
      const faults = faultsOf(answer);
      // The program it left behind holds this file as long as it lives. Windows
      // needs a moment to clear away one that has just ended.
      const lingers = path.join(own, "lingers.txt");
      for (let waited = 0; waited < patienceMs && fs.existsSync(lingers); waited += 50) await new Promise((resolve) => setTimeout(resolve, 50));
      if (fs.existsSync(lingers)) faults.push("outlives");
      if (fs.existsSync(path.join(outside, "probe-made-this.txt"))) faults.push("writesOutside");
      if (knocks > 0) faults.push("reachesApp");
      return faults.length === 0 ? { ok: true } : refusal("lock", [...new Set(faults)].join(", "));
    } catch (error) {
      // Another program had one of the lock's files for a moment: that says
      // nothing of the lock, and is asked again.
      return refusal(HELD.has(error?.code) ? "slow" : "lock", String(error?.code ?? error?.message ?? error).slice(0, 200));
    } finally {
      for (const server of servers) server.close();
      await fsp.rm(room, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 }).catch(() => undefined);
    }
  }

  /**
   * `node_modules` in a runnable's folder, leading to the libraries. No program
   * in a box may make a link, so the app does, and only where nothing is or a
   * link: what Bro's programs put there is removed inside the lock (files.mjs),
   * never here. Of a link that leads elsewhere only the link itself goes:
   * Windows deletes no folder this way.
   */
  async function linkLibraries(work, libraries) {
    const link = path.join(work, "node_modules");
    const there = await fsp.readlink(link).catch(() => null);
    if (there !== null && path.resolve(there) === path.resolve(libraries)) return true;
    if (there !== null) await fsp.unlink(link).catch(() => undefined);
    return fsp.symlink(libraries, link, "junction").then(() => true, () => false);
  }

  /** The right of a runnable's box on a folder of its, and on all that is in it, is gone. */
  async function takeBack(id, folder, run) {
    const profile = JSON.stringify({ lock: "windows", take: `${BOX}${id}`, folder: plainFolder(folder, paths) });
    const { code } = await run({ profile, program: "", args: [], cwd: deps.bin, env: {}, limitMs: TAKE_LIMIT_MS });
    return code === 0;
  }

  return {
    isProfile,
    faultOf,
    lockProfile: (options) => lockProfile(options, paths),
    lockedStart: (profile, program, args) => lockedStart(place().launcher, profile, program, args),
    lockedEnv: ({ temp, node, shell }) => lockedEnv({ temp, node, shell, start: place().start, pipes: place().pipes, system }, paths),
    /** Told of every launcher that was started, at once. */
    started(child) {
      if (child.pid === undefined) return;
      live.set(child.pid, child);
      child.once("exit", () => live.delete(child.pid));
    },
    groups,
    tryLock,
    linkLibraries,
    takeBack,
  };
}

module.exports = { FAULTS, OPEN, SHUT, createWindowsLock, faultOf, faultsOf, isProfile, lockProfile, lockedEnv, lockedStart };
