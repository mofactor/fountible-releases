/* eslint-disable @typescript-eslint/no-require-imports */
// What every Node in the Windows lock loads before anything else (`--require`,
// in the NODE_OPTIONS that runnableLockWindows.cjs hands in). Node 24 runs in
// Windows' box for apps, but three of its habits meet a shut door there. Each
// is done another way here, so Vite, esbuild, sharp and Bro's own scripts need
// to know nothing of it:
//
//   - A child program's pipes get a name a box may not use, and Node tries for
//     ever (nodejs/node#66374). Here they get none (pipes.c).
//   - "ignore" opens Windows' nowhere (NUL), which is shut. An empty file that
//     is gone with its last user takes its place.
//   - Finding a file's real place asks about every folder above it
//     (nodejs/node#66375). One that is shut counts as an ordinary folder.
//
// And Windows gives a box a temporary folder of Windows' own. The runnable's
// comes back.
//
// On another system it does the same with that system's sockets, which is how
// the tests run the real libraries through it (test/runnableLockStart.test.cjs).

const childProcess = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const net = require("node:net");
const os = require("node:os");
const path = require("node:path");
const { Duplex } = require("node:stream");
const { fileURLToPath } = require("node:url");
const util = require("node:util");

const WINDOWS = process.platform === "win32";
/** libuv's own number for a file that is gone with its last handle. */
const GONE_AT_THE_END = 0x40;

// ------------------------------------------------------------- the environment

if (process.env.RUNNABLE_TEMP) for (const name of WINDOWS ? ["TEMP", "TMP"] : ["TMPDIR"]) process.env[name] = process.env.RUNNABLE_TEMP;
if (WINDOWS && process.env.RUNNABLE_HOME) for (const name of ["APPDATA", "LOCALAPPDATA"]) process.env[name] = process.env.RUNNABLE_HOME;

/** The two ends of a line to a child, as numbers of open files (pipes.c). */
const pair = (() => {
  if (!WINDOWS) return null;
  const made = { exports: {} };
  process.dlopen(made, process.env.RUNNABLE_PIPES);
  return made.exports;
})();

const secret = () => crypto.randomBytes(12).toString("hex");

/** An empty file with no name to find it by, once nobody has it open. */
function emptyFile() {
  const file = path.join(os.tmpdir(), `nowhere-${secret()}`);
  const { O_RDWR, O_CREAT, O_EXCL } = fs.constants;
  const fd = fs.openSync(file, O_RDWR | O_CREAT | O_EXCL | (WINDOWS ? GONE_AT_THE_END : 0), 0o600);
  if (!WINDOWS) fs.unlinkSync(file);
  return { fd, close: () => fs.closeSync(fd) };
}

// ----------------------------------------------------------- a child's streams

/** The child's end of a line where lines have names, open at once. */
function farEnd(name) {
  const socket = net.connect(name);
  socket.on("error", () => undefined);
  return { fd: socket._handle.fd, close: () => socket.destroy() };
}

/**
 * The app's end of a line to a child: what Node calls child.stdin, child.stdout
 * and so on. On another system, where it is a socket with a name, Node answers
 * the connection a moment after it is made, and whoever started the child wants
 * its streams now. So this one stands in: what is written waits, and what is
 * read comes when it comes.
 */
class Line extends Duplex {
  constructor(at) {
    super({ readable: at > 0, writable: true, allowHalfOpen: false });
    this.at = at;
    this.real = null;
    this.waiting = [];
    this.kept = true;
    if (pair) {
      const [near, far] = pair();
      this.far = { fd: far, close: () => fs.closeSync(far) };
      this.meet(new net.Socket({ fd: near, readable: true, writable: true, pauseOnCreate: true }));
      return;
    }
    // A socket's name has room for about 100 letters: the shorter way to it.
    const whole = path.join(os.tmpdir(), `r-${secret().slice(0, 8)}`);
    const near = path.relative(process.cwd(), whole);
    const name = near.length < whole.length ? near : whole;
    this.server = net.createServer({ pauseOnConnect: true }, (real) => this.meet(real));
    this.server.on("error", (error) => this.destroy(error));
    this.server.listen(name);
    this.far = farEnd(name);
  }

  meet(real) {
    this.server?.close();
    if (this.destroyed) {
      real.destroy();
      return;
    }
    this.real = real;
    if (!this.kept) real.unref();
    real.on("error", (error) => this.destroy(error));
    if (this.at > 0) {
      real.on("data", (chunk) => {
        if (!this.push(chunk)) real.pause();
      });
      real.on("end", () => this.push(null));
      // One cut off in the middle has no end of its own.
      real.on("close", () => real.readableEnded || this.destroy());
      real.pause();
    }
    for (const work of this.waiting.splice(0)) work(real);
  }

  /** What Node hands on when one child's stream is given to another as it is. */
  get _handle() {
    return this.real?._handle ?? null;
  }

  whenMet(work) {
    if (this.real) work(this.real);
    else this.waiting.push(work);
  }

  _read() {
    this.whenMet((real) => real.resume());
  }

  _write(chunk, encoding, done) {
    this.whenMet((real) => real.write(chunk, encoding, done));
  }

  _final(done) {
    this.whenMet((real) => (real.destroyed || real.writableEnded ? done() : real.end(() => done())));
  }

  _destroy(error, done) {
    this.waiting = [];
    if (this.real) this.real.destroy();
    else this.server?.close();
    done(error);
  }

  ref() {
    this.kept = true;
    (this.real ?? this.server).ref();
    return this;
  }

  unref() {
    this.kept = false;
    (this.real ?? this.server).unref();
    return this;
  }
}

const isPipe = (what) => what === "pipe" || what === "overlapped" || (typeof what === "number" && what < 0);

/** `stdio` as a list, the way Node reads it. */
function listOf(stdio) {
  const list = Array.isArray(stdio) ? [...stdio] : Array(3).fill(stdio ?? "pipe");
  while (list.length < 3) list.push(undefined);
  return Array.from(list, (what, at) => what ?? (at < 3 ? "pipe" : "ignore"));
}

const { ChildProcess } = childProcess;
const spawnPlain = ChildProcess.prototype.spawn;

// `spawn`, `exec` and `execFile` all come through here.
ChildProcess.prototype.spawn = function spawn(options) {
  const wanted = listOf(options.stdio);
  if (wanted.includes("ipc")) {
    throw new Error("fork() and an \"ipc\" channel don't work in this folder on Windows. Use node:worker_threads, or spawn() and its stdin and stdout.");
  }
  const lines = [];
  const lent = [];
  let answer;
  try {
    const stdio = wanted.map((what, at) => {
      if (isPipe(what)) {
        lines[at] = new Line(at);
        lent.push(lines[at].far);
        return lines[at].far.fd;
      }
      if (what !== "ignore") return what;
      const nowhere = emptyFile();
      lent.push(nowhere);
      return nowhere.fd;
    });
    answer = spawnPlain.call(this, { ...options, stdio });
  } catch (error) {
    for (const line of lines) line?.destroy();
    throw error;
  } finally {
    // The child has its own by now. Held here too, no line would ever end.
    for (const end of lent) end.close();
  }
  // Out of handles, Node leaves the child without a list of its streams.
  this.stdio ??= [];
  lines.forEach((line, at) => {
    this.stdio[at] = line;
    if (at === 0 || !this.pid) return;
    // "close" comes when the child has ended and all it said is read.
    this._closesNeeded += 1;
    line.once("close", () => {
      this._closesGot += 1;
      if (this._closesGot === this._closesNeeded) this.emit("close", this.exitCode, this.signalCode);
    });
  });
  [this.stdin, this.stdout, this.stderr] = this.stdio;
  return answer;
};

// ------------------------------------------- a child that is waited for at once

const [NO_ROOM] = [...util.getSystemErrorMap()].find(([, [name]]) => name === "ENOBUFS");
const waited = process.binding("spawn_sync");
const waitedPlain = waited.spawn;

// `spawnSync`, `execSync` and `execFileSync`. Nothing else runs meanwhile, so
// files do for pipes: what goes in is written before, what came out read after.
waited.spawn = function spawn(options) {
  const lent = [];
  const outputs = [];
  try {
    const stdio = options.stdio.map((entry, at) => {
      const pipe = entry.type === "pipe" || entry.type === "overlapped";
      if (!pipe && entry.type !== "ignore") return entry;
      const file = emptyFile();
      lent.push(file);
      if (pipe && entry.input?.byteLength > 0) fs.writeSync(file.fd, entry.input, 0, entry.input.byteLength, 0);
      if (pipe && entry.writable) outputs[at] = file.fd;
      return { type: "fd", fd: file.fd };
    });
    const result = waitedPlain.call(this, { ...options, stdio });
    if (!result.output) return result;
    const most = options.maxBuffer ?? Infinity;
    result.output = stdio.map((_, at) => {
      if (outputs[at] === undefined) return null;
      const size = fs.fstatSync(outputs[at]).size;
      const bytes = Buffer.alloc(Math.min(size, most));
      for (let from = 0; from < bytes.length; ) {
        const got = fs.readSync(outputs[at], bytes, from, bytes.length - from, from);
        if (got === 0) break;
        from += got;
      }
      if (size > most) result.error ??= NO_ROOM;
      return bytes;
    });
    return result;
  } finally {
    for (const file of lent) file.close();
  }
};

// ------------------------------------------------------------ a file's real place

const isShut = (error) => error?.code === "EPERM" || error?.code === "EACCES";

/** Follows links as `fs.realpath` does. A folder on the way that may not be
 *  asked about is no link of the runnable's, and stays as it is written. */
function createRealPath({ lstat, readlink, paths }) {
  const shut = new Set();
  return (target) => {
    let whole = paths.resolve(target);
    for (let links = 0; links <= 40; links += 1) {
      const { root } = paths.parse(whole);
      const parts = whole.slice(root.length).split(paths.sep).filter((part) => part !== "");
      let here = root;
      let link = null;
      for (let at = 0; at < parts.length && link === null; at += 1) {
        here = paths.join(here, parts[at]);
        if (shut.has(here)) continue;
        try {
          if (lstat(here).isSymbolicLink()) link = paths.resolve(paths.dirname(here), readlink(here), ...parts.slice(at + 1));
        } catch (error) {
          if (!isShut(error)) throw error;
          shut.add(here);
        }
      }
      if (link === null) return here;
      whole = link;
    }
    throw Object.assign(new Error(`ELOOP: too many symbolic links encountered, realpath '${target}'`), { code: "ELOOP", syscall: "realpath", path: String(target) });
  };
}

const follow = createRealPath({ lstat: fs.lstatSync, readlink: fs.readlinkSync, paths: path });

function realpathSync(target, options) {
  const text = target instanceof URL ? fileURLToPath(target) : String(target);
  const place = follow(text);
  return (typeof options === "string" ? options : options?.encoding) === "buffer" ? Buffer.from(place) : place;
}

function realpath(target, options, done) {
  const answer = typeof options === "function" ? options : done;
  if (typeof answer !== "function") throw new TypeError("The callback must be a function.");
  let place;
  try {
    place = realpathSync(target, typeof options === "function" ? undefined : options);
  } catch (error) {
    process.nextTick(answer, error);
    return;
  }
  process.nextTick(answer, null, place);
}

realpathSync.native = realpathSync;
realpath.native = realpath;
fs.realpathSync = realpathSync;
fs.realpath = realpath;
fs.promises.realpath = async (target, options) => realpathSync(target, options);
// `import { realpathSync } from "node:fs"` sees these too.
require("node:module").syncBuiltinESMExports();

module.exports = { createRealPath };
