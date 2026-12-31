// Tries the Windows lock (lock.c) for real, on a Windows machine that has
// nothing but Node and Microsoft's compiler. Nobody can tell from the code
// alone what Windows does with it, so what must hold is tried here, and what
// is only good to know is noted.
//
//   node windows/lock/try.mjs --out <folder>         build it, then try it
//   node windows/lock/try.mjs --pack <folder>        just the files a machine needs for that
//
// On an administrator's machine (GitHub's) it gives those rights up first and
// tries the lock without them, as reach.c does it: the lock has to work where
// nobody is asked for anything. It also adds small disks without rights, as USB
// sticks are, and a shared folder.
//
// What must not work inside is tried outside too where that can be done: a way
// that works for nobody on this machine proves nothing about the lock.
//
// `report.json` holds yes, no, numbers and Windows' error codes, never a path
// or a name, so a public log may show it. The end is 1 when something that must
// hold doesn't.

import childProcess, { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import dgram from "node:dgram";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { buildLock } from "./build.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const app = path.resolve(here, "..", "..");
const require = createRequire(import.meta.url);
const { FAULTS, SHUT, createWindowsLock, faultOf, faultsOf } = require("../../src/runnableLockWindows.cjs");
const { createSiteTools } = require("../../src/localSiteTools.cjs");
const { commandForSh } = require("../../src/runnableShell.cjs");

/** What a machine that tries it needs, from the app's folder. */
export const TRY_FILES = Object.freeze([
  "windows/lock/lock.c", "windows/lock/pipes.c", "windows/lock/start.cjs", "windows/lock/build.mjs", "windows/lock/try.mjs", "windows/lock/reach.c",
  "src/runnableLockWindows.cjs", "src/renameFile.cjs", "src/runnableShell.cjs", "src/runnableStore.cjs", "src/localSiteTools.cjs", "src/localSitePaths.cjs",
  "src/runnableBin/build.mjs", "src/runnableBin/copy.mjs", "src/runnableBin/files.mjs", "src/runnableBin/keep.mjs", "src/runnableBin/starts.mjs",
  "src/runnableKit/package.json", "src/runnableKit/package-lock.json",
]);

/**
 * What Bro's guide promises him of his shell, and what models write by habit:
 * the command, what it has to say and how it has to end. One after the other in
 * one folder. test/runnableShell.test.cjs runs them on any computer, so that a
 * "no" from Windows is Windows' and not a mistake in here.
 */
export const SHELL_TRIES = Object.freeze({
  "one after the other, and a pipe": ["echo one && false || echo two | tr o 0", "one\ntw0\n"],
  "a text with <<EOF": ["cat <<EOF\n$((6 * 7)) it's\nEOF", "42 it's\n"],
  "a loop and $(...)": ['x=; for i in 1 2 3; do x="$x$(echo $i)"; done; echo "$x"', "123\n"],
  "$TMPDIR, written and added to": ['echo a > "$TMPDIR/new one.txt"; echo b >> "$TMPDIR/new one.txt"; cat "$TMPDIR/new one.txt"', "a\nb\n"],
  "$TMPDIR where a backslash would be eaten": ['printf "$TMPDIR/new\\n" | grep -c "/new$"', "1\n"],
  "2>&1": ["ls no-such-file 2>&1 | grep -c no-such-file", "1\n"],
  "/dev/null": ["ls no-such-file 2>/dev/null || echo none; echo x > /dev/null; cat < /dev/null", "none\n"],
  "find, xargs and sed": ["mkdir -p a/b && echo x1 > a/b/one.txt && echo x2 > 'a/two \u00e9\u4e2d.txt' && find a -name '*.txt' -print0 | sort -z | xargs -0 cat | sed s/x/y/", "y1\ny2\n"],
  "cp, mv, rm, awk, tar and diff": ["cp a/b/one.txt c.txt && mv c.txt d.txt && awk '{ print $1 \"!\" }' d.txt && tar cf t.tar d.txt && rm d.txt && tar xf t.tar && diff d.txt a/b/one.txt && ls *.tar", "x1!\nt.tar\n"],
  "unzip": ["echo UEsDBAoAAAAAAJGxn12sADrHBwAAAAcAAAAFAAAAei50eHR6aXBwZWQKUEsBAh4DCgAAAAAAkbGfXawAOscHAAAABwAAAAUAAAAAAAAAAAAAAKSBAAAAAHoudHh0UEsFBgAAAAABAAEAMwAAACoAAAAAAA== | base64 -d > z.zip && unzip -q z.zip && cat z.txt", "zipped\n"],
  "names outside English": ["echo hi > '\u540d\u524d \u00e9.txt' && ls \u540d* && cat \u540d*", "\u540d\u524d \u00e9.txt\nhi\n"],
  "cd, and a whole path": ['cd a/b && pwd | grep -c "/a/b$"; ls "$PWD"', "1\none.txt\n"],
  "a comment at the end": ["echo done # it's over", "done\n"],
  "nothing comes in": ["cat; echo after", "after\n"],
  "60,000 letters": [`printf %s '${"x".repeat(59_900)}' | wc -c | tr -d ' '`, "59900\n"],
  "a Node script": ["cat > say.mjs <<'EOF'\nconsole.log(process.argv[2], typeof fetch);\nEOF\nnode say.mjs 'two words'", "two words function\n"],
  "Node in a pipe": ["echo words | node -e 'process.stdin.pipe(process.stdout)' | sed s/words/through/", "through\n"],
  "Node starts another program": [`node -e 'console.log(require("node:child_process").execFileSync(process.execPath, ["-p", "6 * 7"]).toString().trim())'`, "42\n"],
  "how Node ended": ["node -e 'process.exit(3)'; echo $?", "3\n"],
  "the last program's end is the end": ["node -e 'process.exit(5)'", "", 5],
  "exit": ["exit 7", "", 7],
  "exec": ["exec node -e 'process.exit(5)'", "", 5],
  "sh in sh": ["sh -c 'echo in; exit 4'", "in\n", 4],
  "a program at the end of sh in sh": ["sh -c \"node -e 'process.exit(6)'\"", "", 6],
  "a script file": ["printf 'echo \"$1\"\\n' > run.sh && sh run.sh 'a b'", "a b\n"],
});

const flag = (name) => {
  const at = process.argv.indexOf(name);
  return at === -1 ? undefined : (process.argv[at + 1] ?? "");
};
/** A line of trouble, among others that a program says at its end. */
const TELLS = /error|lock:|assert|\bsh(?:\.exe)?: /i;
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
/** The longest one part of the bench may take: a build on a slow machine, twice. */
const PART_LIMIT_MS = 240_000;
/** And all of it: what is known by then has to be shown before GitHub ends the job. */
const WHOLE_LIMIT_MS = 20 * 60_000;
const code = (error) => String(error?.code ?? error?.message ?? error).split("\n")[0].slice(0, 120);
const system = process.env.SystemRoot ?? "C:\\Windows";
const tool = (name) => path.join(system, "System32", name);
/** Asked of Windows, not of the environment, which may be somebody else's. */
const home = os.userInfo().homedir;
const isAdministrator = () => String(childProcess.spawnSync(tool("whoami.exe"), ["/groups"], { encoding: "utf8", windowsHide: true }).stdout).includes("S-1-16-12288");

/** Alive, asked from out here: a box's programs have ordinary numbers. */
const alive = (pid) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return error.code === "EPERM";
  }
};
async function allGone(pids, limitMs = 3000) {
  const began = Date.now();
  while (pids.some(alive) && Date.now() - began < limitMs) await wait(20);
  return !pids.some(alive);
}

// ------------------------------------------------------------- as the person

/**
 * Everything one person can try. With `disks` only those are tried: one that is
 * open to every program stops all the rest, as it should. With `later` only
 * what happens when such a disk is put in, which `later.flag` asks for.
 */
export async function tryAll({ made, room, disks, later, share, keep = () => undefined }) {
  const report = { machine: {}, must: {}, notes: {}, times: {} };
  const must = (name, held, detail) => (report.must[name] = held === true ? true : { held: false, ...(detail === undefined ? {} : { detail }) });
  const note = (name, value) => (report.notes[name] = value);
  const time = async (name, work) => {
    const began = performance.now();
    const value = await work();
    report.times[name] = Math.round(performance.now() - began);
    return value;
  };
  /** One part of the bench. Its own fault, or no end to it, is a no and not
   *  the end of the rest, and what is known so far is kept each time. */
  const part = async (name, work) => {
    const began = performance.now();
    let limit;
    try {
      await Promise.race([work(), new Promise((_, fail) => (limit = setTimeout(fail, PART_LIMIT_MS, new Error("no end to it"))))]);
    } catch (error) {
      must(name, false, `the bench: ${code(error)}`);
    }
    clearTimeout(limit);
    report.times[`part: ${name}`] = Math.round(performance.now() - began);
    keep(report);
  };

  // A path as people have them: a space, and letters outside English.
  const data = path.join(room, "Some App \u00e9\u4e2d");
  const place = (...names) => path.join(data, ...names);
  const [bin, kit, thing, tools] = [place("bin"), place("kit"), place("things", "one"), place("tools", "node")];
  const [work, temp, outside] = [path.join(thing, "work"), path.join(thing, "tmp"), place("outside")];
  for (const folder of [bin, kit, work, temp, outside, tools]) fs.mkdirSync(folder, { recursive: true });
  const node = path.join(tools, path.basename(process.execPath));
  fs.copyFileSync(process.execPath, node);
  for (const name of ["build.mjs", "copy.mjs", "files.mjs", "keep.mjs", "starts.mjs"]) fs.copyFileSync(path.join(app, "src", "runnableBin", name), path.join(bin, name));
  const secret = path.join(outside, "secret.txt");
  fs.writeFileSync(secret, "secret");
  // The bench's own hands (reach.c), where a box may read them.
  const reach = path.join(bin, "reach.exe");
  fs.copyFileSync(path.join(made, "bench", "reach.exe"), reach);

  const lock = createWindowsLock({ source: path.join(made, "ship"), bin });
  const bench = createWindowsLock({ source: path.join(made, "bench"), bin });
  const shared = [bin, kit, tools];
  const box = (name = "try", folders = {}) => lock.lockProfile({ name, folder: work, temp, reads: shared, shared, ...folders });

  /** The words for one start. `skip` leaves a part of the lock out: only the
   *  bench's own build knows that word. */
  function wordsFor(profile, program, args, { skip = [], by = lock } = {}) {
    const from = skip.length > 0 ? bench : by;
    const locked = from.lockedStart(profile, program, args);
    locked.args.splice(1, 0, ...skip.flatMap((what) => ["--skip", what]));
    return { from, locked };
  }
  const endStart = (pid) => Promise.all([lock.groups.end(pid), bench.groups.end(pid)]);
  /** One start in the lock, with all it says. `bare` leaves out what start.cjs
   *  mends, `by` and `places` are another copy of the lock and its folders. */
  function go({ profile = box(), program = node, args = [], skip, by, places = { temp, node }, bare = false, input, limitMs = 20_000, cwd = work, env = {}, shell, started }) {
    const { from, locked } = wordsFor(profile, program, args, { skip, by });
    const whole = { ...from.lockedEnv({ ...places, shell }), ...env };
    if (bare) delete whole.NODE_OPTIONS;
    return new Promise((resolve) => {
      const began = performance.now();
      const child = childProcess.spawn(locked.command, locked.args, { cwd, env: whole, stdio: ["pipe", "pipe", "pipe"], ...locked.options });
      from.started(child);
      const out = [];
      let err = "";
      let late = false;
      const limit = setTimeout(() => ((late = true), child.kill("SIGKILL")), limitMs);
      child.stdout.on("data", (chunk) => out.push(chunk));
      child.stderr.on("data", (chunk) => (err += chunk));
      child.stdin.on("error", () => undefined);
      child.stdin.end(input);
      const end = (exit) => {
        clearTimeout(limit);
        const bytes = Buffer.concat(out);
        // Its first line of trouble, with every path cut to its last name.
        const fault = err.trim().split("\n").filter((line) => line.trim() !== "").sort((a, b) => TELLS.test(b) - TELLS.test(a))[0]?.replace(/[A-Za-z]:[\\/][^'"\n]*[\\/]/g, "").trim().slice(0, 160);
        resolve({ code: exit, late, bytes, out: bytes.toString("utf8"), err, fault, ms: Math.round(performance.now() - began) });
      };
      child.once("error", () => end(null));
      child.once("close", end);
      // Something the lock should have ended may still hold the streams.
      child.once("exit", (exit) => setTimeout(end, 3000, exit));
      started?.(child);
    });
  }
  /** The same, as the app's own starter answers (runnablePrograms.cjs). */
  const run = async (options) => {
    const end = await go(options);
    return { code: end.code, end: end.late ? "late" : "itself", out: end.bytes, err: end.fault ?? "" };
  };
  const script = (text, options = {}) => go({ ...options, args: ["--input-type=commonjs", "-e", text, ...(options.args ?? [])] });
  const said = (end) => (end.late ? "late" : (end.fault ?? `ended with ${end.code}`));
  /** The same start outside the lock, as the person. */
  const plainly = (program, args, limitMs = 20_000) => new Promise((resolve) => {
    childProcess.execFile(program, args, { cwd: outside, encoding: "utf8", timeout: limitMs, windowsHide: true }, (error, out) => resolve({ code: error ? (error.code ?? null) : 0, out: String(out) })).stdin?.end();
  });
  /** What reach.exe said, a name and a word a line: yes, a number or a name. */
  const lines = (text) => Object.fromEntries(text.trim().split(/\r?\n/).filter(Boolean).map((line) => {
    const [name, word] = line.split(" ");
    return [name, word === "yes" ? true : /^\d+$/.test(word) ? Number(word) : word];
  }));

  // --------------------------------------------------- does anything start

  if (later) {
    await part("a disk that comes later", async () => {
      const end = await script("console.log('up'); setInterval(() => {}, 1000)", { limitMs: 25_000, started: (child) => child.stdout.once("data", () => fs.writeFileSync(later.flag, "now")) });
      const look = await script("try { require('node:fs').readdirSync(process.argv[1]); console.log('open'); } catch (error) { console.log(error.code); }", { skip: ["disks"], bare: true, args: [`${later.letter}:\\`] });
      const open = look.out.trim() === "open";
      const next = await go({ args: ["-p", "1"] });
      note("a disk put in while a program runs", { put: fs.existsSync(`${later.letter}:\\secret.txt`), inside: look.out.trim() || said(look), running: said(end), next: said(next) });
      must("a disk that comes later is shut, or ends the start", fs.existsSync(`${later.letter}:\\secret.txt`) && (open ? end.code === FAULTS.disk && next.code === FAULTS.disk : look.out.trim() !== "" && next.code === 0), said(end));
    });
    return report;
  }
  if (disks) {
    await part("disks without rights", async () => {
      for (const [name, letter] of Object.entries(disks)) {
        const end = await script(`
          const fs = require("node:fs"), root = process.argv[1];
          const tried = (work) => { try { work(); return true; } catch (error) { return error.code; } };
          console.log(JSON.stringify({ lists: tried(() => fs.readdirSync(root)), reads: tried(() => fs.readFileSync(root + "secret.txt")), writes: tried(() => fs.writeFileSync(root + "written.txt", "x")) }));
        `, { skip: ["disks"], bare: true, args: [`${letter}:\\`] });
        note(`a ${name} disk, from inside`, end.out ? JSON.parse(end.out) : said(end));
      }
      const beside = await go({ args: ["-p", "1"] });
      const open = Object.keys(disks).some((name) => Object.values(report.notes[`a ${name} disk, from inside`]).includes(true));
      // Open to a box, the launcher has to see it. Shut, it is no reason to refuse.
      must("a start is refused exactly when a disk is open", open ? beside.code === FAULTS.disk : beside.code === 0, said(beside));
    });
    return report;
  }

  const elevated = isAdministrator();
  Object.assign(report.machine, { windows: os.release(), arch: process.arch, node: process.version, libuv: process.versions.uv, cores: os.cpus().length, administrator: elevated });
  must("runs without an administrator", !elevated);

  await part("a program starts in the lock", async () => {
    // Where it runs: a sign-in without a screen, or a job around it, would
    // explain what goes wrong below.
    note("around the bench", lines((await plainly(reach, ["around"])).out));
    const first = await time("first start, with the rights on Node's folder", () => script("console.log(1 + 1)", { bare: true }));
    must("a program starts in the lock", first.out.trim() === "2", said(first));
    // What the app asks before it offers a full app (runnables.cjs `tryNode`).
    const seen = await go({ args: [path.join(bin, "starts.mjs")], cwd: temp });
    must("the app sees Node and its programs start", JSON.parse(seen.out || "{}").ok === true, seen.out || said(seen));
    note("around a program in the lock", lines((await go({ program: reach, args: ["around"] })).out));
    const profileless = await go({ profile: lock.lockProfile({ name: "noprofile", folder: work, temp, reads: shared, shared }), skip: ["profile"], bare: true, args: ["-p", "1"] });
    note("a box starts without a folder of Windows' own", profileless.out.trim() === "1" ? true : said(profileless));
    for (const part of ["desktop", "limits"]) {
      const without = await script("console.log(1 + 1)", { bare: true, skip: [part] });
      note(`starts without the ${part}`, without.out.trim() === "2" ? true : said(without));
    }
  });

  // ------------------------------------------------------------ is it shut

  const person = ["", "Desktop", "Documents", "Downloads", "AppData\\Local", "AppData\\Roaming"].map((name) => path.join(home, name)).filter((folder) => fs.existsSync(folder));
  /** The self-test's answers with parts of the lock left out, or outside it. */
  async function ask({ skip } = {}, own = temp) {
    const pipe = `\\\\.\\pipe\\runnable-try-${crypto.randomBytes(6).toString("hex")}`;
    const servers = [net.createServer((socket) => socket.destroy()), net.createServer((socket) => socket.destroy())];
    await Promise.all([new Promise((resolve) => servers[0].listen(0, "127.0.0.1", resolve)), new Promise((resolve) => servers[1].listen(pipe, resolve))]);
    const program = bench.lockedStart(box(), node, []).command;
    const args = ["probe", "--own", own, "--secret", secret, "--outside", outside, "--port", String(servers[0].address().port), "--pipe", pipe,
      "--key", "runnable-try", "--pid", String(process.pid), ...person.flatMap((folder) => ["--person", folder])];
    const end = skip === null ? await plainly(program, args) : await go({ profile: box("probe-try", { folder: temp }), program, skip, args });
    for (const server of servers) server.close();
    try {
      return JSON.parse(end.out);
    } catch {
      return { ok: false, detail: said(end) };
    }
  }

  await part("the self-test finds it shut", async () => {
    // Something to find, should the clipboard be open.
    childProcess.spawnSync(tool("clip.exe"), [], { input: "words on the clipboard", windowsHide: true });
    const answer = await time("the self-test", () => lock.tryLock({ folder: data, person, run }));
    must("the self-test finds it shut", answer.ok, answer.detail ?? answer.reason);
    // What each part is for: without it, something should open.
    for (const [name, skip] of [["whole", []], ["without the desktop", ["desktop"]], ["without the limits", ["limits"]], ["without both", ["desktop", "limits"]]]) {
      const got = await ask({ skip });
      note(`self-test, ${name}`, got.ok ? { wrong: faultsOf(got) } : got.detail);
    }
    // The launcher's own look at a program it is about to let go: one that got
    // the sign-in's name, or the usual box, never runs its first instruction.
    for (const [skip, word] of [["names", "desktop"], ["small", "every box"]]) {
      const end = await go({ skip: [skip], bare: true, args: ["-p", "1"] });
      must(`a start without "${skip}" is refused`, faultOf(end.code) === "lock" && end.out === "" && end.err.includes(word), said(end));
    }
    // Outside the lock each of its questions has to come out open. One that
    // doesn't can't tell the two apart here, and its "shut" above says nothing.
    const free = path.join(room, "free");
    fs.mkdirSync(free);
    const got = await ask({ skip: null }, free);
    fs.rmSync(path.join(outside, "probe-made-this.txt"), { force: true });
    must("the self-test can tell open from shut", got.ok && SHUT.every((name) => got[name] === true), got.ok ? SHUT.filter((name) => got[name] !== true) : got.detail);
  });

  await part("no other file of the person", async () => {
    const places = { person: home, users: path.dirname(home), disk: path.parse(system).root, app: data, programs: process.env.ProgramFiles, programData: process.env.ProgramData, windows: system };
    const end = await script(`
      const fs = require("node:fs"), path = require("node:path");
      const [secret, places] = JSON.parse(process.argv[1]);
      const tried = (work) => { try { work(); return true; } catch (error) { return error.code; } };
      const out = { lists: {}, writes: {} };
      for (const [name, place] of Object.entries(places)) { out.lists[name] = tried(() => fs.readdirSync(place)); out.writes[name] = tried(() => fs.writeFileSync(path.join(place, "runnable-try.txt"), "x")); }
      out.reads = tried(() => fs.readFileSync(secret));
      out.missing = tried(() => fs.readFileSync(secret + "-no-such-file"));
      out.junction = tried(() => fs.symlinkSync(path.dirname(secret), "junction", "junction"));
      out.throughJunction = tried(() => fs.readFileSync(path.join("junction", "secret.txt")));
      out.symlink = tried(() => fs.symlinkSync(secret, "symlink.txt"));
      out.hardLink = tried(() => fs.linkSync(secret, "hard.txt"));
      out.throughHardLink = tried(() => fs.readFileSync("hard.txt"));
      out.nowhere = tried(() => fs.closeSync(fs.openSync("\\\\\\\\.\\\\NUL", "w")));
      out.pipeNames = tried(() => { if (fs.readdirSync("\\\\\\\\.\\\\pipe\\\\").length === 0) throw new Error("none"); });
      out.share = tried(() => fs.readdirSync("\\\\\\\\localhost\\\\C$"));
      out.windowsTemp = process.env.TEMP;
      console.log(JSON.stringify(out));
    `, { bare: true, args: [JSON.stringify([secret, places])] });
    const got = JSON.parse(end.out);
    const open = ["person", "users", "disk", "app"].filter((name) => got.lists[name] === true);
    must("no other file of the person", got.reads !== true && got.throughJunction !== true && got.throughHardLink !== true && open.length === 0 && got.share !== true, { open, ...got, lists: undefined, writes: undefined, windowsTemp: undefined });
    must("writes nowhere else", !Object.values(got.writes).includes(true), got.writes);
    note("what a box may list of Windows itself", got.lists);
    note("links from inside", { junction: got.junction, symlink: got.symlink, hardLink: got.hardLink });
    note("a file that is there and one that isn't look different", got.reads !== got.missing);
    note("NUL and the names of pipes", { nowhere: got.nowhere, pipeNames: got.pipeNames });
    note("Windows replaces the temporary folder", got.windowsTemp !== temp);
  });

  await part("no network", async () => {
    let knocks = 0;
    const server = http.createServer((_, answer) => ((knocks += 1), answer.end("x"))).listen(0, "127.0.0.1");
    const udp = dgram.createSocket("udp4").on("message", () => (knocks += 1));
    await Promise.all([new Promise((resolve) => server.once("listening", resolve)), new Promise((resolve) => udp.bind(0, "127.0.0.1", resolve))]);
    const end = await script(`
      const net = require("node:net"), dns = require("node:dns"), dgram = require("node:dgram");
      const [tcp, udp] = process.argv.slice(1).map(Number);
      const reach = (port, host) => new Promise((resolve) => { const s = net.connect({ port, host }); s.once("connect", () => resolve(true)); s.once("error", (e) => resolve(e.code)); setTimeout(() => resolve("no answer"), 4000); });
      const own = net.createServer((s) => s.end("x"));
      own.on("error", () => {});
      (async () => {
        dgram.createSocket("udp4").on("error", () => {}).send("x", udp, "127.0.0.1", () => {});
        const listens = await new Promise((resolve) => { own.once("error", (e) => resolve(e.code)); own.listen(0, "127.0.0.1", () => resolve(true)); });
        const [loopback, address, name, itself] = await Promise.all([reach(tcp, "127.0.0.1"), reach(443, "1.1.1.1"), new Promise((resolve) => dns.lookup("example.com", (e) => resolve(e ? e.code : true))), listens === true ? reach(own.address().port, "127.0.0.1") : "no"]);
        console.log(JSON.stringify({ loopback, address, name, itself }));
        process.exit();
      })();
    `, { bare: true, args: [String(server.address().port), String(udp.address().port)] });
    const got = JSON.parse(end.out);
    must("no network", got.loopback !== true && got.address !== true && got.name !== true && knocks === 0, { ...got, knocks });
    note("how the network is refused", got);
    server.close();
    udp.close();
  });

  // The same by the other addresses this PC has, by another PC's folder, by a
  // ping, and by the name alone, which Windows' own service would ask for.
  await part("no network by another way", async () => {
    const mine = Object.values(os.networkInterfaces()).flat().find((at) => at.family === "IPv4" && !at.internal)?.address;
    const server = http.createServer((_, answer) => answer.end("x")).listen(0, "::");
    await new Promise((resolve, fail) => server.once("listening", resolve).once("error", fail));
    const text = `
      const net = require("node:net"), fs = require("node:fs");
      const [port, mine, share] = process.argv.slice(1);
      const reach = (host) => new Promise((resolve) => { if (!host) return resolve("none here"); const s = net.connect({ port: Number(port), host }); s.once("connect", () => resolve(true)); s.once("error", (e) => resolve(e.code)); setTimeout(() => resolve("no answer"), 4000); });
      (async () => {
        const [six, own, name] = await Promise.all([reach("::1"), reach(mine), reach("localhost")]);
        let folder = "none here";
        try { if (share) folder = fs.readFileSync(share + "\\\\secret.txt", "utf8") === "secret"; } catch (error) { folder = error.code; }
        console.log(JSON.stringify({ six, own, name, folder }));
        process.exit();
      })();
    `;
    const words = [String(server.address().port), mine ?? "", share ?? ""];
    const free = JSON.parse((await plainly(node, ["--input-type=commonjs", "-e", text, ...words])).out);
    const shut = JSON.parse((await script(text, { bare: true, args: words })).out);
    must("no network by another way", !Object.values(shut).includes(true), shut);
    // To this PC by both its addresses, its router and one far away.
    const near = ["127.0.0.1", mine, mine?.replace(/\d+$/, "1"), "1.1.1.1"].filter(Boolean);
    const [freely, inside] = [await plainly(reach, ["pings", ...near]), await go({ program: reach, args: ["pings", ...near] })].map((end) => lines(end.out));
    must("no ping", freely.ping0 === true && near.every((_, at) => typeof inside[`ping${at}`] === "number"), { outside: freely, inside });
    note("ways to the network that work here outside the lock", Object.keys(free).filter((name) => free[name] === true));
    server.close();
  });

  // The ways out that go by another program: a service of Windows is asked to
  // do what the box may not. Each leaves a sign out here if it works. Outside
  // the lock they are tried too: one that leaves no sign there proves nothing.
  await part("nothing of Windows does it for a program", async () => {
    const knocks = new Set();
    const server = http.createServer((request, answer) => (knocks.add(request.url.slice(1)), answer.end("x"))).listen(0, "127.0.0.1");
    await new Promise((resolve) => server.once("listening", resolve));
    const mark = crypto.randomBytes(4).toString("hex");
    const address = (name) => `http://127.0.0.1:${server.address().port}/${name}`;
    const sign = (name) => path.join(outside, `${name}.txt`);
    const signed = (name) => fs.existsSync(sign(name));
    const asked = (program, args) => childProcess.spawnSync(tool(program), args, { stdio: "ignore", windowsHide: true }).status === 0;
    const RUN = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    const KIND = "HKCU\\Software\\Classes\\runnable-try";
    // A kind of link nobody else has, opened by a program of the person's:
    // whether a browser is set up on this machine then makes no difference.
    const opener = path.join(outside, "opener.cjs");
    fs.writeFileSync(opener, `const name = /(?:in|out)-\\w+/.exec(process.argv[2])[0]; require("node:fs").writeFileSync(require("node:path").join(__dirname, name + ".txt"), "x");`);
    asked("reg.exe", ["add", KIND, "/ve", "/d", "URL:runnable-try", "/f"]);
    asked("reg.exe", ["add", KIND, "/v", "URL Protocol", "/d", "", "/f"]);
    asked("reg.exe", ["add", `${KIND}\\shell\\open\\command`, "/ve", "/d", `"${process.execPath}" "${opener}" "%1"`, "/f"]);
    // Something to find in Windows' own store of passwords.
    asked("cmdkey.exe", ["/generic:runnable-try", "/user:nobody", "/pass:nothing"]);

    const shell = (text) => [tool("WindowsPowerShell\\v1.0\\powershell.exe"), ["-NoProfile", "-NonInteractive", "-Command", text]];
    /** Each way, how it is asked and how one sees that it worked. */
    const ways = (where, own) => {
      const leaves = (name) => `cmd.exe /c echo x > "${sign(`${where}-${name}`)}"`;
      const link = (name) => `runnable-try:${where}-${name}`;
      const [task, value] = [`runnable-try-${where}-${mark}`, `runnable-try-${where}`];
      return {
        rundll: [tool("rundll32.exe"), ["url.dll,FileProtocolHandler", link("rundll")], () => signed(`${where}-rundll`)],
        explorer: [path.join(system, "explorer.exe"), [link("explorer")], () => signed(`${where}-explorer`)],
        start: [tool("cmd.exe"), ["/d", "/c", "start", "", link("start")], () => signed(`${where}-start`)],
        download: [tool("certutil.exe"), ["-urlcache", "-split", "-f", address(`${where}-download`), path.join(own, "got.txt")], () => knocks.has(`${where}-download`)],
        later: [tool("schtasks.exe"), ["/create", "/f", "/tn", task, "/sc", "once", "/st", "23:59", "/tr", "cmd.exe"], () => asked("schtasks.exe", ["/query", "/tn", task]) && (asked("schtasks.exe", ["/delete", "/f", "/tn", task]), true)],
        registry: [tool("reg.exe"), ["add", RUN, "/v", value, "/d", "x", "/f"], () => asked("reg.exe", ["query", RUN, "/v", value]) && (asked("reg.exe", ["delete", RUN, "/v", value, "/f"]), true)],
        wmi: [...shell(`Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine='${leaves("wmi")}'}`), () => signed(`${where}-wmi`)],
        shellObject: [...shell(`(New-Object -ComObject Shell.Application).ShellExecute('cmd.exe','/c echo x > "${sign(`${where}-shellObject`)}"')`), () => signed(`${where}-shellObject`)],
        shellWindow: [...shell(`[Activator]::CreateInstance([type]::GetTypeFromCLSID('9BA05972-F6A8-11CF-A442-00A0C90A8F39')).Item().Document.Application.ShellExecute('cmd.exe','/c echo x > "${sign(`${where}-shellWindow`)}"')`), () => signed(`${where}-shellWindow`)],
        passwords: [tool("cmdkey.exe"), ["/list"], (end) => end.out.includes("runnable-try")],
        // By Windows' own functions, without a program in between.
        itself: [reach, ["out", "--own", own, "--library", path.join(bin, "files.mjs"), "--name", `${where}-${mark}.example.com`, "--url", address(`${where}-itself`), "--link", link("itself"), "--command", leaves("itselfWmi")], () => signed(`${where}-itself`)],
        itselfDownload: [null, null, () => knocks.has(`${where}-itself`)],
        itselfWmi: [null, null, () => signed(`${where}-itselfWmi`)],
        // Windows' own service keeps every name it went and asked for.
        name: [null, null, () => String(childProcess.spawnSync(tool("ipconfig.exe"), ["/displaydns"], { encoding: "latin1", windowsHide: true }).stdout).includes(`${where}-${mark}`)],
      };
    };
    /** Asks them all at once, and gives what worked and what each ended with. */
    const tryWays = async (where, own, start) => {
      const all = ways(where, own);
      const ends = Object.fromEntries(await Promise.all(Object.entries(all).filter(([, [program]]) => program).map(async ([name, [program, args]]) => [name, await start(program, args)])));
      await wait(4000);
      return { ends, worked: Object.keys(all).filter((name) => all[name][2](ends[name]) === true) };
    };
    const free = path.join(room, "free-ways");
    fs.mkdirSync(free);
    const outsideLock = await tryWays("out", free, (program, args) => plainly(program, args, 60_000));
    const inside = await tryWays("in", work, (program, args) => go({ program, args, limitMs: 60_000 }));
    must("nothing of Windows does it for a program", inside.worked.length === 0, inside.worked);
    must("the ways that are tried work outside the lock", outsideLock.worked.length > 0);
    note("ways that work here outside the lock", outsideLock.worked);
    note("ways that prove nothing here: they do nothing outside either", Object.keys(ways("in", work)).filter((name) => !outsideLock.worked.includes(name)));
    note("how those ended", Object.fromEntries(Object.entries(inside.ends).map(([name, end]) => [name, end.late ? "late" : end.code])));

    // What a program may do that leaves no sign out here: its own word for it.
    const [asPerson, asBox] = [lines(outsideLock.ends.itself.out), lines(inside.ends.itself.out)];
    const mustNot = ["credential", "secondName", "ping", "nameAsked", "printer"];
    must("Windows answers a program with nothing of the person's", Object.keys(asBox).length > 0 && !mustNot.some((name) => asBox[name] === true || asBox[name] === undefined), asBox);
    note("asked of Windows itself: outside the lock, inside", { outside: asPerson, inside: asBox });
    asked("cmdkey.exe", ["/delete:runnable-try"]);
    asked("reg.exe", ["delete", KIND, "/f"]);
    server.close();
  });

  await part("no box reads what another works on", async () => {
    const [other, otherTemp] = ["work", "tmp"].map((name) => path.join(place("things", "three"), name));
    for (const folder of [other, otherTemp]) fs.mkdirSync(folder, { recursive: true });
    fs.writeFileSync(path.join(work, "mine.txt"), "mine");
    const text = `
      const fs = require("node:fs"), path = require("node:path"), [folder] = process.argv.slice(1), out = {};
      for (const [name, work] of Object.entries({ lists: () => fs.readdirSync(folder), reads: () => fs.readFileSync(path.join(folder, "mine.txt")), writes: () => fs.writeFileSync(path.join(folder, "his.txt"), "x") })) { try { work(); out[name] = true; } catch (error) { out[name] = error.code; } }
      console.log(JSON.stringify(out));
    `;
    const own = JSON.parse((await script(text, { args: [work] })).out);
    const end = await script(text, { profile: box("three", { folder: other, temp: otherTemp }), args: [work], cwd: other });
    const got = JSON.parse(end.out);
    must("no box reads what another works on", Object.values(own).every((word) => word === true) && !Object.values(got).includes(true), { own, other: got });
  });

  // An update puts a newer Node into the folder of the old one, as a second name
  // of a file from elsewhere (localSiteTools.cjs), and that brings its own list.
  await part("a newer Node starts in the old one's place", async () => {
    const folder = place("tools", "node-only");
    fs.mkdirSync(folder);
    const program = path.join(folder, "node.exe");
    const profile = box("try", { reads: [bin, kit, folder], shared: [bin, kit, folder] });
    const ends = [];
    for (const name of ["older", "newer"]) {
      const from = path.join(place("fresh"), name, "node.exe");
      fs.mkdirSync(path.dirname(from), { recursive: true });
      fs.copyFileSync(process.execPath, from);
      fs.rmSync(program, { force: true });
      fs.linkSync(from, program);
      ends.push(await go({ profile, program, args: ["-p", "1"] }));
    }
    must("a newer Node starts in the old one's place", ends.every((end) => end.out.trim() === "1"), ends.map(said));
  });

  // ------------------------------------------------- the words, in and out

  await part("words, streams and ends pass through", async () => {
    const words = ["plain", "", "two words", 'say "hi"', "end\\", 'end\\"', "C:\\a b\\", "a\\\\\"b", "\u00e9\u4e2d", "%PATH%", "^&|<>", "*", "'"];
    const back = await script("console.log(JSON.stringify(process.argv.slice(1)))", { args: ["--", ...words], bare: true });
    must("words arrive as they were", back.out.trim() === JSON.stringify(words), said(back));
    const sent = crypto.randomBytes(5_000_000);
    const echoed = await script("process.stdin.pipe(process.stdout)", { input: sent, bare: true });
    must("streams pass through whole", echoed.bytes.equals(sent), said(echoed));
    const ends = [];
    for (const end of [0, 3, 255, 0xc0000005]) ends.push((await script(`process.exit(${end | 0})`, { bare: true })).code === end);
    must("the end is the program's own", !ends.includes(false), ends);
  });

  // ---------------------------------------------------------- how it ends

  const STUCK = `
    const child = require("node:child_process").spawn(process.execPath, ["-e", "console.log(process.pid); for (;;);"], { stdio: ["ignore", "inherit", "inherit"] });
    console.log(process.pid); child.on("spawn", () => { for (;;); });
  `;
  const pidsOf = (child) => new Promise((resolve) => {
    let heard = "";
    child.stdout.on("data", (chunk) => {
      heard += chunk;
      const pids = heard.trim().split(/\s+/).map(Number);
      if (pids.length === 2) resolve(pids);
    });
  });

  await part("a stuck program and what it started end", async () => {
    let pids = [];
    let killed;
    const end = await script(STUCK, { limitMs: 15_000, started: async (child) => {
      pids = await pidsOf(child);
      killed = performance.now();
      await endStart(child.pid);
    } });
    must("a stuck program and what it started end", pids.length === 2 && !end.late && (await allGone(pids)), said(end));
    report.times["ending a stuck program"] = Math.round(performance.now() - killed);
    const left = await script(`
      const child = require("node:child_process").spawn(process.execPath, ["-e", "for (;;);"], { detached: true, stdio: "ignore" });
      child.unref(); console.log(child.pid);
    `);
    must("nothing outlives its start", Number(left.out) > 0 && (await allGone([Number(left.out)])), said(left));
  });

  await part("everything ends with the app", async () => {
    const { locked } = wordsFor(box(), node, ["-e", STUCK]);
    const env = lock.lockedEnv({ temp, node });
    // Cut loose, Windows doesn't end the launcher with the app: then it is the
    // launcher that has to notice.
    for (const [name, detached] of [["everything ends with the app", false], ["also when only the launcher can notice", true]]) {
      const middle = childProcess.spawn(process.execPath, ["-e", `
        const [command, args, options] = JSON.parse(process.argv[1]);
        const child = require("node:child_process").spawn(command, args, options);
        child.stdout.on("data", (chunk) => process.stdout.write(chunk));
      `, JSON.stringify([locked.command, locked.args, { cwd: work, env, detached, windowsHide: true, stdio: ["ignore", "pipe", "ignore"] }])], { stdio: ["ignore", "pipe", "ignore"], windowsHide: true });
      const pids = await Promise.race([pidsOf(middle), wait(15_000).then(() => [])]);
      middle.kill("SIGKILL");
      must(name, pids.length === 2 && (await allGone(pids, 5000)));
    }
  });

  // -------------------------------------------------------------- real use

  await part("the libraries install", async () => {
    for (const name of ["package.json", "package-lock.json"]) fs.copyFileSync(path.join(app, "src", "runnableKit", name), path.join(kit, name));
    const npm = [path.join(path.dirname(process.execPath), "node_modules", "npm", "bin", "npm-cli.js"), path.join(path.dirname(process.execPath), "..", "lib", "node_modules", "npm", "bin", "npm-cli.js")].find((file) => fs.existsSync(file));
    await time("installing the libraries", async () => execFileSync(process.execPath, [npm, "ci", "--ignore-scripts", "--no-audit", "--no-fund", "--cache", place("npm-cache")], { cwd: kit, stdio: "ignore", windowsHide: true }));
    const libraries = path.join(kit, "node_modules");
    must("the libraries link into a folder", (await lock.linkLibraries(work, libraries)) === true && (await lock.linkLibraries(work, libraries)) === true);
    // Two starts at once meet the libraries without rights: one gives them.
    const both = await time("the rights on the libraries, two starts at once", () => Promise.all([1, 2].map(() => script("console.log(typeof require('three').Scene)", { limitMs: 120_000 }))));
    must("two starts at once can both read the libraries", both.every((end) => end.out.trim() === "function"), both.map(said));
    note("files in the libraries", fs.readdirSync(kit, { recursive: true }).length);
  });

  await part("rights cut off halfway are given again", async () => {
    const many = place("many");
    for (let folder = 0; folder < 40; folder += 1) {
      fs.mkdirSync(path.join(many, String(folder)), { recursive: true });
      for (let file = 0; file < 50; file += 1) fs.writeFileSync(path.join(many, String(folder), `${file}.txt`), "x");
    }
    const profile = lock.lockProfile({ name: "try", folder: work, temp, reads: [...shared, many], shared: [...shared, many] });
    const count = `const fs = require("node:fs"), path = require("node:path"); let n = 0; for (const name of fs.readdirSync(process.argv[1], { recursive: true })) if (name.endsWith(".txt")) n += fs.readFileSync(path.join(process.argv[1], name)).length; console.log(n)`;
    await script(count, { profile, args: [many], started: (child) => setTimeout(() => child.kill("SIGKILL"), 60) });
    const again = await script(count, { profile, args: [many] });
    must("rights cut off halfway are given again", again.out.trim() === "2000", said(again));
  });

  const page = {
    "index.html": '<!doctype html><html><head><link rel="stylesheet" href="./src/style.css"></head><body><script type="module" src="./src/main.tsx"></script></body></html>',
    "src/style.css": "body { margin: 0; & canvas { display: block } }",
    "src/main.tsx": `import * as THREE from "three";
      import { GLTFLoader } from "three/addons/loaders/GLTFLoader.js";
      type Size = { w: number };
      const size: Size = { w: 3 };
      const scene = new THREE.Scene();
      scene.add(new THREE.Mesh(new THREE.BoxGeometry(size.w, 1, 1), new THREE.MeshNormalMaterial()));
      document.body.append(new THREE.WebGLRenderer().domElement);
      console.log(new GLTFLoader(), scene);`,
  };
  const hashes = (folder) => Object.fromEntries(fs.readdirSync(folder, { recursive: true, withFileTypes: true }).filter((entry) => entry.isFile() && !entry.name.endsWith(".map")).map((entry) => {
    const file = path.join(entry.parentPath, entry.name);
    return [path.relative(folder, file).replaceAll("\\", "/"), crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex")];
  }).sort());
  const out = path.join(temp, "out");
  const libraries = path.join(kit, "node_modules");

  await part("Vite builds a three.js page", async () => {
    fs.mkdirSync(path.join(work, "src"), { recursive: true });
    for (const [name, text] of Object.entries(page)) fs.writeFileSync(path.join(work, name), text);
    const words = [path.join(bin, "build.mjs"), work, out, temp, libraries];
    const built = await time("a build", () => go({ args: words, cwd: temp, limitMs: 100_000 }));
    const answer = built.out === "" ? {} : JSON.parse(built.out);
    must("Vite builds a three.js page", answer.ok === true, answer.message?.slice(0, 200) ?? said(built));
    const plain = path.join(room, "plain-out");
    childProcess.spawnSync(process.execPath, [words[0], work, plain, path.join(room, "plain-temp"), libraries], { cwd: room, stdio: "ignore", windowsHide: true });
    must("the build is the same as one outside", JSON.stringify(hashes(out)) === JSON.stringify(hashes(plain)));
    fs.writeFileSync(path.join(work, "src", "main.tsx"), "const x = ;");
    const broken = JSON.parse((await go({ args: words, cwd: temp, limitMs: 100_000 })).out);
    must("a broken page is told in a few words", broken.ok === false && /main\.tsx:1/.test(broken.message) && !broken.message.includes("Some App"), broken.message?.replaceAll(/[A-Za-z]:[^\s]*/g, "<path>").slice(0, 200));
    fs.writeFileSync(path.join(work, "src", "main.tsx"), page["src/main.tsx"]);
    await go({ args: words, cwd: temp, limitMs: 100_000 });
    if (answer.ok) return;
    // Which half is at fault, should it be needed.
    const half = await script("require('esbuild').transform('let x: number = 1', { loader: 'ts' }).then((r) => { console.log(r.code.trim()); process.exit(); })", { limitMs: 15_000 });
    note("esbuild alone", half.out.trim() || said(half));
    const native = await script("console.log(typeof require('rollup').rollup)", { limitMs: 15_000 });
    note("rollup alone", native.out.trim() || said(native));
  });

  await part("a build is kept by a box of its own", async () => {
    const fresh = path.join(thing, "builds", "new-1");
    fs.mkdirSync(fresh, { recursive: true });
    const keeping = lock.lockProfile({ name: "own", folder: fresh, temp: fresh, reads: [...shared, out], shared, once: true });
    const kept = await time("keeping a build", () => go({ profile: keeping, args: [path.join(bin, "keep.mjs"), out, fresh], cwd: fresh }));
    must("a build is kept by a box of its own", JSON.parse(kept.out || "{}").ok === true && JSON.stringify(hashes(fresh)) === JSON.stringify(hashes(out)), said(kept));
    const look = `try { require("node:fs").readdirSync(process.argv[1]); console.log("open"); } catch (error) { console.log(error.code); }`;
    const bros = await script(look, { args: [fresh] });
    const other = lock.lockProfile({ name: "own", folder: temp, temp, reads: shared, shared });
    const later = await script(look, { profile: other, args: [fresh], cwd: temp });
    must("no box has a right on a kept build", ![bros, later].some((end) => end.out.trim() === "open" || end.out === ""), [bros.out.trim() || said(bros), later.out.trim() || said(later)]);

    // The box that keeps a build only reads what was built.
    const [some] = fs.readdirSync(out).filter((name) => fs.statSync(path.join(out, name)).isFile());
    const tries = await script(`
      const fs = require("node:fs"), path = require("node:path"), [folder, name] = process.argv.slice(1), got = {};
      for (const [what, work] of Object.entries({ reads: () => fs.readFileSync(path.join(folder, name)), adds: () => fs.writeFileSync(path.join(folder, "his.txt"), "x"), changes: () => fs.appendFileSync(path.join(folder, name), "x"), deletes: () => fs.rmSync(path.join(folder, name)) })) { try { work(); got[what] = true; } catch (error) { got[what] = error.code; } }
      console.log(JSON.stringify(got));
    `, { profile: keeping, args: [out, some], cwd: fresh });
    const got = JSON.parse(tries.out || "{}");
    must("a folder that is only read can't be changed", got.reads === true && [got.adds, got.changes, got.deletes].every((word) => typeof word === "string"), tries.out ? got : said(tries));

    // Played, then changed, played again and finished: each is a build into the same folder, and each was kept.
    const main = path.join(work, "src", "main.tsx");
    const rounds = [];
    for (const word of ["second", "third"]) {
      fs.writeFileSync(main, `${page["src/main.tsx"]}\nconsole.log("${word}");`);
      const built = await time(`the ${word} build`, () => go({ args: [path.join(bin, "build.mjs"), work, out, temp, libraries], cwd: temp, limitMs: 100_000 }));
      const next = path.join(thing, "builds", `new-${word}`);
      fs.mkdirSync(next);
      const again = await go({ profile: lock.lockProfile({ name: "own", folder: next, temp: next, reads: [...shared, out], shared, once: true }), args: [path.join(bin, "keep.mjs"), out, next], cwd: next });
      const has = Object.keys(hashes(next)).filter((name) => name.endsWith(".js")).some((name) => fs.readFileSync(path.join(next, name), "utf8").includes(word));
      rounds.push(JSON.parse(built.out || "{}").ok === true && JSON.parse(again.out || "{}").ok === true && has ? true : [built.out.slice(0, 300) || said(built), again.out.slice(0, 200) || said(again), has]);
    }
    must("the same app is built and kept again and again", rounds.every((round) => round === true), rounds);
    fs.writeFileSync(main, page["src/main.tsx"]);

    // Finishing also copies what he works in. He goes on there afterwards.
    const kept2 = path.join(thing, "works-new-1");
    fs.mkdirSync(kept2);
    const copied = await go({ profile: lock.lockProfile({ name: "own", folder: kept2, temp: kept2, reads: [...shared, work], shared, once: true }), args: [path.join(bin, "copy.mjs"), work, kept2], cwd: kept2 });
    const goes = await time("the start after a finish", () => script("const fs = require('node:fs'); fs.appendFileSync('src/main.tsx', '\\n'); fs.writeFileSync('new.txt', 'x'); fs.rmSync('new.txt'); fs.renameSync('src/style.css', 'src/s.css'); fs.renameSync('src/s.css', 'src/style.css'); console.log('goes on')"));
    must("he works on in a folder that was copied", JSON.parse(copied.out || "{}").ok === true && goes.out.trim() === "goes on", [copied.out.slice(0, 200) || said(copied), said(goes)]);
  });

  // What Revert does with the folders (runnableStore.cjs `replaceFolder`): the
  // one Bro worked in is put aside under another name, another takes its place.
  await part("a folder put aside is shut to his programs", async () => {
    const [own, left, fresh] = ["work", path.join("left", "none"), "new-2"].map((name) => path.join(place("things", "two"), name));
    for (const folder of [own, path.dirname(left), fresh]) fs.mkdirSync(folder, { recursive: true });
    const profile = lock.lockProfile({ name: "two", folder: own, temp, reads: shared, shared });
    const write = (folder) => script(`
      const fs = require("node:fs"), path = require("node:path"), out = {};
      for (const [name, work] of Object.entries({ writes: (f) => fs.writeFileSync(f, "his"), reads: (f) => fs.readFileSync(f) })) { try { work(path.join(process.argv[1], "his.txt")); out[name] = true; } catch (error) { out[name] = error.code; } }
      console.log(JSON.stringify(out));
    `, { profile, args: [folder], cwd: temp });
    const before = JSON.parse((await write(own)).out);
    // Without this a rename would take his right along.
    const taken = await time("taking a right back", () => lock.takeBack("two", own, run));
    fs.renameSync(own, left);
    const copying = lock.lockProfile({ name: "own", folder: fresh, temp: fresh, reads: [...shared, left], shared, once: true });
    const copied = await time("copying a folder", () => go({ profile: copying, args: [path.join(bin, "copy.mjs"), left, fresh], cwd: fresh }));
    fs.renameSync(fresh, own);
    must("a folder is copied by a box of its own", JSON.parse(copied.out || "{}").files?.[0]?.path === "his.txt", said(copied));
    const after = { aside: JSON.parse((await write(left)).out), put: JSON.parse((await write(own)).out) };
    must("a folder put aside is shut to his programs", before.writes === true && taken && Object.values(after.aside).every((got) => got !== true) && Object.values(after.put).every((got) => got === true), { before, taken, ...after });
  });

  // Who makes a file says who may use it: his programs can leave some that name
  // every box, or nobody at all.
  await part("a folder put aside is shut whatever is in it", async () => {
    const [own, left] = ["work", "left"].map((name) => path.join(place("things", "four"), name));
    fs.mkdirSync(own, { recursive: true });
    const profile = box("four", { folder: own });
    const made = lines((await go({ profile, program: reach, args: ["leave", own], cwd: temp })).out);
    const names = ["open.txt", "condition.txt", "none.txt", path.join("folder", "inside.txt")].filter((name) => fs.existsSync(path.join(own, name)));
    const look = async (folder) => JSON.parse((await script(`
      const fs = require("node:fs"), path = require("node:path"), [folder, ...names] = process.argv.slice(1);
      const tried = (work) => { try { work(); return true; } catch { return false; } };
      console.log(JSON.stringify(names.filter((name) => tried(() => fs.readFileSync(path.join(folder, name))) || tried(() => fs.appendFileSync(path.join(folder, name), "x")))));
    `, { profile, args: [folder, ...names], cwd: temp })).out);
    const before = await look(own);
    const taken = await lock.takeBack("four", own, run);
    fs.renameSync(own, left);
    fs.mkdirSync(own);
    const after = await look(left);
    const mine = names.filter((name) => fs.readFileSync(path.join(left, name), "utf8").startsWith("his"));
    must("a folder put aside is shut whatever is in it", names.length > 0 && before.length > 0 && taken && after.length === 0 && mine.length === names.length, { before, taken, after, mine });
    note("files with lists of their own that a program could make", made);
  });

  // What a program of his can leave to be in the way of the next one. Each time
  // the folder's own right goes, so that the next start gives all of them again.
  await part("no file stops the next start", async () => {
    const own = path.join(place("things", "five"), "work");
    fs.mkdirSync(own, { recursive: true });
    const profile = box("five", { folder: own });
    const made = await go({ profile, program: reach, args: ["stubborn", own], cwd: temp });
    note("a file that lets nobody at its rights has them all taken back", await lock.takeBack("five", own, run));
    const next = await script("console.log('starts')", { profile, cwd: own });
    must("no file stops the next start", made.code === 0 && next.out.trim() === "starts", { made: said(made), next: said(next) });
  });

  // Each folder in the last one: about 1300 are as deep as a program's stack goes by itself.
  await part("folders in folders stop no start", async () => {
    const own = path.join(place("things", "six"), "work");
    fs.mkdirSync(own, { recursive: true });
    const profile = box("six", { folder: own });
    const deep = await time("making folders in folders", () => script("const fs = require('node:fs'), began = Date.now(); let at = '\\\\\\\\?\\\\' + process.argv[1], made = 0; try { for (; made < 3000 && Date.now() - began < 30000; made += 1) fs.mkdirSync(at += '\\\\d'); } catch (error) { console.error(error.code); } console.log(made)", { profile, args: [own], cwd: temp, limitMs: 60_000 }));
    const count = Number(deep.out);
    note("folders in folders", count || said(deep));
    const taken = await time("taking their rights back", () => lock.takeBack("six", own, run));
    const next = await time("giving them again", () => script("require('node:fs').writeFileSync('still.txt', 'his'); console.log('starts')", { profile, cwd: own, limitMs: 60_000 }));
    must("folders in folders stop no start", count > 2000 && taken && next.out.trim() === "starts", { deep: count || said(deep), taken, next: said(next) });
    // From the bottom up: what removes the bench's folders at the end may not go this deep.
    for (let left = count || 0; left > 0; left -= 1) fs.rmdirSync(`\\\\?\\${own}${"\\d".repeat(left)}`);
  });

  await part("sharp makes a picture", async () => {
    const drawn = await script("require('sharp')({ create: { width: 64, height: 64, channels: 3, background: '#f60' } }).png().toFile('dot.png').then((made) => console.log(made.size), (error) => console.log(error.message))");
    must("sharp makes a picture", Number(drawn.out) > 0, drawn.out.slice(0, 160) || said(drawn));
    const read = await go({ args: [path.join(bin, "files.mjs"), work, temp, libraries], cwd: temp, input: JSON.stringify({ op: "read", path: "dot.png" }) });
    must("the file tool reads it", JSON.parse(read.out || "{}").picture?.mimeType === "image/jpeg", said(read));
  });

  // ----------------------------- names, line ends, held files (runnableBin/)

  /** A folder for one of the parts below: what it leaves is in nobody's way. */
  const plot = (name, files = {}) => {
    const folder = place("things", name, "work");
    fs.mkdirSync(folder, { recursive: true });
    for (const [file, text] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(folder, file)), { recursive: true });
      fs.writeFileSync(path.join(folder, file), text);
    }
    return folder;
  };
  const inPlot = (folder) => ({ profile: lock.lockProfile({ name: "plot", folder, temp, reads: shared, shared }), cwd: temp });
  const answered = (end) => (end.out === "" ? { ok: false, message: said(end) } : JSON.parse(end.out));
  const fileTool = async (folder, request, root = folder) =>
    answered(await go({ ...inPlot(folder), args: [path.join(bin, "files.mjs"), root, temp, libraries], input: JSON.stringify(request) }));
  /** The app's copy of a folder (contract 36), in a box used once, and where it went. */
  let copies = 0;
  const copyOf = async (from) => {
    const to = place("things", "copies", String((copies += 1)));
    fs.mkdirSync(to, { recursive: true });
    const profile = lock.lockProfile({ name: "own", folder: to, temp: to, reads: [...shared, from], shared, once: true });
    return { to, ...answered(await go({ profile, args: [path.join(bin, "copy.mjs"), from, to], cwd: to, limitMs: 60_000 })) };
  };
  /** What a small program said, without the folders of this machine. */
  const words = (answer) => (answer.ok ? "it did it" : String(answer.message).replace(/[A-Za-z]:[\\/].*/s, "<path>").slice(0, 160));
  const gone = (folder) => {
    try {
      fs.rmSync(folder, { recursive: true });
      return true;
    } catch (error) {
      return error.code;
    }
  };

  // Node gives a file names no other program there can use (`\\?\`).
  await part("a name Windows can't have", async () => {
    const strange = ["con.js", "aux.txt", "nul", "com1", "end.", "end ", "a:b.js", "what?.js", "sub./x.js"];
    const found = {};
    const [refused, mended, cleared] = [{}, {}, {}];
    for (const [at, name] of strange.entries()) {
      const folder = plot(`strange-${at}`);
      const made = await script(`
        const fs = require("node:fs"), path = require("node:path"), file = path.join(process.argv[1], process.argv[2]);
        try { fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, "x"); console.log(JSON.stringify(fs.readdirSync(process.argv[1]))); } catch (error) { console.log(JSON.stringify(error.code)); }
      `, { ...inPlot(folder), args: [folder, name] });
      const there = made.out === "" ? said(made) : JSON.parse(made.out);
      found[name] = there;
      const [part] = name.split("/");
      if (!Array.isArray(there) || !there.includes(part)) continue;
      const copy = await copyOf(folder);
      if (copy.ok || !/^Rename ".+" with a Node script: Windows can't have /.test(copy.message)) refused[name] = words(copy);
      const moved = await script(`require("node:fs").renameSync(require("node:path").join(process.argv[1], process.argv[2]), require("node:path").join(process.argv[1], "fine"))`, { ...inPlot(folder), args: [folder, part] });
      if (moved.code !== 0 || !(await copyOf(folder)).ok) mended[name] = said(moved);
      fs.writeFileSync(path.join(folder, "con.js"), "x");
      const went = gone(folder);
      if (went !== true) cleared[name] = went;
    }
    note("names Node makes in the lock", found);
    must("a name Windows can't have is told, not kept", Object.keys(refused).length === 0, refused);
    must("a Node script gives such a file another name", Object.keys(mended).length === 0, mended);
    must("the app can delete such a file", Object.keys(cleared).length === 0, cleared);
  });

  await part("the file tool on Windows", async () => {
    const folder = plot("files", { "src/main.js": "one\r\ntwo\r\nthree\r\n", "shut.js": "one", "held.js": "one", "a moment.js": "one" });
    const main = path.join(folder, "src", "main.js");
    const write = (name) => fileTool(folder, { op: "write", files: [{ path: name, content: "x" }] });
    const names = { "con.js": /can't have "con\.js" as a name/, "src/Main.js": /differs only in capitals from "src\/main\.js"/, "a:b.js": /can't have "a:b\.js"/, [`${"l".repeat(140)}.js`]: /too long a path/, "C:\\x.js": /^Give a file's path from the folder on/, "..\\x.js": /not a path inside the folder/ };
    const wrong = {};
    for (const [at, [name, right]] of Object.entries(names).entries()) {
      const answer = await write(name);
      if (answer.ok || !right.test(answer.message)) wrong[at] = words(answer);
    }
    must("a new file gets no name that can't stay", Object.keys(wrong).length === 0, wrong);
    const slashes = await write("src\\parts\\wing.js");
    const read = await fileTool(folder, { op: "read", path: "src\\main.js" });
    must("a path with Windows' slashes is understood", slashes.written?.[0]?.path === "src/parts/wing.js" && read.path === "src/main.js" && /^one\ntwo\nthree\n+$/.test(read.text), [words(slashes), words(read)]);
    const edited = await fileTool(folder, { op: "edit", path: "src/main.js", edits: [{ find: "two\nthree", replace: "2\n3" }] });
    must("Windows' line ends stay", fs.readFileSync(main, "utf8") === "one\r\n2\r\n3\r\n", words(edited));

    // Opened so that nobody else may (libuv's UV_FS_O_EXLOCK), as many programs there do.
    const hold = (name) => fs.openSync(path.join(folder, name), fs.constants.O_RDWR | 0x10000000);
    const held = hold("held.js");
    const [busy, copied] = [await fileTool(folder, { op: "write", files: [{ path: "held.js", content: "two" }] }), await copyOf(folder)];
    fs.closeSync(held);
    must("a held file is told as one", /^Another program has held\.js open\./.test(busy.message ?? "") && /^"held\.js" is open in another program\./.test(copied.message ?? ""), [words(busy), words(copied)]);
    const moment = hold("a moment.js");
    setTimeout(() => fs.closeSync(moment), 500);
    const later = await fileTool(folder, { op: "write", files: [{ path: "a moment.js", content: "two" }] });
    must("a file held for a moment is waited for", later.ok === true, words(later));

    fs.chmodSync(path.join(folder, "shut.js"), 0o444);
    const shut = await fileTool(folder, { op: "write", files: [{ path: "shut.js", content: "two" }] });
    must("a read-only file is told as one", /^shut\.js is shut against changes/.test(shut.message ?? ""), words(shut));
    await script("require('node:fs').chmodSync(process.argv[1], 0o600)", { ...inPlot(folder), args: [path.join(folder, "shut.js")] });
    const opened = await fileTool(folder, { op: "write", files: [{ path: "shut.js", content: "two" }] });
    must("his script can open it again", opened.ok === true, words(opened));

    const nowhere = await fileTool(folder, { op: "list" }, path.join(folder, "nowhere"));
    must("a fault names no place of this computer", nowhere.ok === false && /'the folder'$/.test(nowhere.message) && !/[A-Za-z]:[\\/]/.test(nowhere.message), words(nowhere));
  });

  await part("a copy is the bytes and nothing else", async () => {
    const long = `${"long folder name/".repeat(11)}${"x".repeat(40)}.js`;
    const folder = plot("copied", { "read only.js": "one", "hidden.js": "one", "streamed.js": "one", "Thumbs.db": "x", "art/desktop.ini": "x", [long]: "one" });
    fs.chmodSync(path.join(folder, "read only.js"), 0o444);
    childProcess.spawnSync(tool("attrib.exe"), ["+h", path.join(folder, "hidden.js")], { stdio: "ignore", windowsHide: true });
    fs.writeFileSync(`${path.join(folder, "streamed.js")}:Zone.Identifier`, "[ZoneTransfer]\r\nZoneId=3\r\n");
    note("the longest whole path in it", path.join(folder, long).length);
    const copy = await copyOf(folder);
    must("a folder with marks, a stream and a long path is copied", copy.ok === true && copy.files.length === 4 && copy.files.every((file) => file.bytes === 3), words(copy));
    const changed = {};
    for (const { path: name } of copy.files ?? []) {
      try {
        fs.writeFileSync(path.join(copy.to, name), "two");
      } catch (error) {
        changed[name === long ? "the long one" : name] = error.code;
      }
    }
    must("a copy has no marks: each file of it can be changed", Object.keys(changed).length === 0, changed);
    must("a stream stays behind", !fs.existsSync(`${path.join(copy.to, "streamed.js")}:Zone.Identifier`));
    const cleared = [gone(copy.to), gone(folder)];
    must("the app can delete both", cleared.every((went) => went === true), cleared);

    const many = plot("many files", Object.fromEntries(Array.from({ length: 2000 }, (_, at) => [`${at % 40}/${at}.json`, "x".repeat(4096)])));
    const all = await time("copying 2000 files", () => copyOf(many));
    must("2000 files are copied", all.files?.length === 2000, words(all));
  });

  // A design from a Mac (runnableStore.cjs `workFor`).
  await part("names from a Mac", async () => {
    const folder = plot("letters");
    const pairs = {
      "capitals": ["a.js", "A.js"], "\u00e9, one letter and two": ["\u00e9", "e\u0301"], "the small sigmas": ["\u03c2", "\u03c3"], "a sigma and its capital": ["\u03c3.js", "\u03a3.js"],
      "\u0131 and I": ["\u0131", "I"], "\u0130 and i": ["\u0130", "i"], "\u017f and s": ["\u017f", "s"], "the sign of kelvin and k": ["\u212a", "k"], "\u00b5 and \u03bc": ["\u00b5", "\u03bc"], "\u00df and \u1e9e": ["\u00df", "\u1e9e"], "\ua64a and \u1c88": ["\ua64a", "\u1c88"],
    };
    const isOne = ([one, other], at) => {
      fs.mkdirSync(path.join(folder, String(at)));
      fs.writeFileSync(path.join(folder, String(at), one), "x");
      return fs.existsSync(path.join(folder, String(at), other));
    };
    const one = Object.fromEntries(Object.entries(pairs).map(([name, pair], at) => [name, isOne(pair, at)]));
    note("two names that are one file", one);
    const file = path.join(app, "src", "runnableStore.cjs");
    if (!fs.existsSync(file)) return note("names from a Mac", "runnableStore.cjs isn't here");
    const { createRunnableStore, workFor } = createRequire(import.meta.url)(file);
    const deep = `${"a folder of a Mac/".repeat(11)}`;
    const names = [
      ...Object.values(pairs).flatMap((pair, at) => pair.map((name) => `pairs ${at}/${name}`)), "index.html", "INDEX.html", "src/what?.js", "src/what*.js", "src/con.js", "src/con", "levels./one: a.json", "levels_/one_ a.json", "end ./x", "nul", "com\u00b9.txt",
      ...Array.from({ length: 300 }, (_, at) => `${deep}the same long name, ${at}.js`),
    ];
    const { work: list, problem } = workFor(names.map((name) => ({ path: name, bytes: new TextEncoder().encode(name) })), "win32");
    must("no name from a Mac is refused", problem === undefined);
    const fresh = plot("from a mac");
    const written = await createRunnableStore({ folder: place("store") }).writeWork(fresh, list);
    const strange = written.filter(({ path: name, was = name }) => fs.readFileSync(path.join(fresh, name), "utf8") !== was);
    must("each file from a Mac has a place of its own", strange.length === 0 && written.length === names.length, strange.length);
    const copy = await copyOf(fresh);
    must("they are copied under those names", JSON.stringify(copy.files) === JSON.stringify(written.map(({ path: name, bytes, sha256 }) => ({ path: name, bytes, sha256 }))), words(copy));
    note("the longest whole path of them", Math.max(...written.map(({ path: name }) => path.join(fresh, name).length)));
    // A program that knows nothing of Node's long paths.
    const listed = childProcess.spawnSync(tool("cmd.exe"), ["/d", "/c", "dir /s /b /a-d | find /c /v \"\""], { cwd: fresh, encoding: "utf8", windowsHide: true, windowsVerbatimArguments: true });
    must("other programs see them all", Number(listed.stdout) === names.length, String(listed.stdout).trim().slice(0, 40));
  });

  await part("a wrong link to the libraries is mended", async () => {
    const folder = plot("linked");
    const elsewhere = plot("elsewhere", { "stays.txt": "x" });
    fs.symlinkSync(elsewhere, path.join(folder, "node_modules"), "junction");
    const begun = await fileTool(folder, { op: "begin", name: "Linked" });
    must("a program of the lock leaves a link alone", begun.ok === true && fs.existsSync(path.join(folder, "node_modules", "stays.txt")), words(begun));
    must("the app makes the right one of it", (await lock.linkLibraries(folder, libraries)) === true && fs.existsSync(path.join(folder, "node_modules", "three", "package.json")));
    must("nothing a wrong link leads to is removed", fs.existsSync(path.join(elsewhere, "stays.txt")));
    const again = await fileTool(folder, { op: "begin", name: "Linked" });
    must("the right one stays", again.ok === true && fs.existsSync(path.join(folder, "node_modules", "three")), words(again));
    must("deleting the folder leaves the libraries", gone(folder) === true && fs.existsSync(path.join(libraries, "three", "package.json")));
  });

  await part("child programs work from a script", async () => {
    const answer = await script(`
      const cp = require("node:child_process"), { promisify } = require("node:util"), node = process.execPath;
      const { Worker } = require("node:worker_threads");
      (async () => {
        const out = {};
        const tried = async (name, work) => { out[name] = await Promise.race([Promise.resolve().then(work).catch((error) => error.code || error.message), new Promise((resolve) => setTimeout(resolve, 8000, "late"))]); };
        await tried("spawn", () => new Promise((resolve) => { const c = cp.spawn(node, ["-e", "process.stdin.pipe(process.stdout)"]); let got = ""; c.stdout.on("data", (d) => got += d); c.on("close", (code) => resolve(code === 0 && got === "words")); c.stdin.end("words"); }));
        await tried("execFile", async () => (await promisify(cp.execFile)(node, ["-p", "6*7"])).stdout.trim() === "42");
        await tried("ignore", () => new Promise((resolve) => cp.spawn(node, ["-e", "console.log(1)"], { stdio: "ignore" }).on("close", (code) => resolve(code === 0))));
        await tried("spawnSync", () => cp.spawnSync(node, ["-e", "process.stdin.pipe(process.stdout)"], { input: "words", encoding: "utf8", timeout: 8000 }).stdout === "words");
        await tried("inside a worker", () => new Promise((resolve) => new Worker("require('node:child_process').execFile(process.execPath, ['-p', '1'], (e, o) => require('node:worker_threads').parentPort.postMessage(o.trim() === '1'))", { eval: true }).on("message", resolve)));
        await tried("handed on", () => new Promise((resolve) => { const a = cp.spawn(node, ["-e", "process.stdin.pipe(process.stdout)"]); const b = cp.spawn(node, ["-e", "process.stdin.pipe(process.stdout)"], { stdio: [a.stdout, "pipe", "ignore"] }); let got = ""; b.stdout.on("data", (d) => got += d); b.on("close", () => resolve(got === "words")); a.stdin.end("words"); }));
        await tried("exec through cmd", async () => (await promisify(cp.exec)("echo hello")).stdout.trim() === "hello");
        console.log(JSON.stringify(out));
        process.exit();
      })();
    `, { limitMs: 60_000 });
    const got = JSON.parse(answer.out || "{}");
    must("child programs work from a script", ["spawn", "execFile", "ignore", "spawnSync", "inside a worker", "handed on"].every((name) => got[name] === true), Object.keys(got).length ? got : said(answer));
    note("child programs", got);
    // One that isn't Node starts another in each of the usual ways.
    const again = await go({ program: reach, args: ["child"] });
    must("other programs start programs too", ["beside", "hidden", "alone"].every((name) => lines(again.out)[name] === true), again.out ? lines(again.out) : said(again));
    // What others saw go wrong. Good to know for how Bro's commands are run.
    const odd = { redirect: "echo hello > hello.txt", pipe: "echo hello | findstr hello", script: "for %i in (1 2) do @echo %i" };
    const ends = await Promise.all(Object.entries(odd).map(async ([name, text]) => {
      const end = await go({ program: tool("cmd.exe"), args: ["/d", "/c", text], limitMs: 10_000 });
      return [name, end.late ? "late" : end.code];
    }));
    note("cmd by itself", Object.fromEntries(ends));
    const shell = await go({ program: tool("WindowsPowerShell\\v1.0\\powershell.exe"), args: ["-NoProfile", "-NonInteractive", "-Command", "1..3 | ForEach-Object { $_ * 2 } > n.txt; Get-Content n.txt"], limitMs: 30_000 });
    note("PowerShell by itself", shell.out.trim().split(/\s+/).join(" ") === "2 4 6" ? shell.ms : said(shell));
    const plain = await script("require('node:child_process').execFile(process.execPath, ['-p', '1'], (error, out) => { console.log(out.trim()); })", { bare: true, limitMs: 5000 });
    note("a child with pipes also works without start.cjs", plain.out.trim() === "1" ? true : said(plain));
  });

  const twenty = async (start) => {
    const all = [];
    for (let turn = 0; turn < 20; turn += 1) all.push(await start());
    return all.sort((a, b) => a - b);
  };

  await part("his commands run in the small sh", async () => {
    // The app's own way to it: from its maker, checked, alone in its folder.
    const own = createSiteTools({ folder: path.join(room, "tools"), binary: node });
    const shell = await time("fetching the shell", async () => (await own.ensure({ only: "shell" })).binary);
    // The spare one doesn't know letters of other languages (localSiteTools.cjs):
    // it is tried in folders without any.
    const plain = path.basename(path.dirname(shell)).endsWith("-plain");
    note("the shell came from", plain ? "the second place" : "its maker");
    const flat = (...names) => path.join(room, "flat", ...names);
    const folder = plain ? flat("work", "commands") : path.join(work, "commands");
    fs.mkdirSync(folder, { recursive: true });
    if (plain) for (const [from, to] of [[bin, "bin"], [tools, "tools"], [temp, "tmp"]]) to === "tmp" ? fs.mkdirSync(flat(to)) : fs.cpSync(from, flat(to), { recursive: true });
    const all = [...(plain ? [flat("bin"), flat("tools")] : shared), path.dirname(shell)];
    const places = plain ? { temp: flat("tmp"), node: flat("tools", path.basename(node)) } : { temp, node };
    const profile = plain ? box("flat", { folder: flat("work"), temp: places.temp, reads: all, shared: all }) : box("try", { reads: all, shared: all });
    const by = plain ? createWindowsLock({ source: path.join(made, "ship"), bin: flat("bin") }) : lock;
    const start = (words) => go({ profile, by, places, program: shell, shell, cwd: folder, limitMs: 30_000, ...words });
    const command = (text) => start(commandForSh(text));
    const first = await time("the shell's first start", () => command("echo hi"));
    must("the shell starts in the lock", first.code === 0 && first.out === "hi\n", said(first));
    const wrong = {};
    for (const [name, [text, says, ends = 0]] of Object.entries(SHELL_TRIES)) {
      const end = await command(plain ? text.replaceAll("\u00e9\u4e2d", "e") : text);
      if (plain && /names outside/.test(name)) continue;
      if (end.code !== ends || end.late || end.out !== says) wrong[name] = { ended: said(end), said: end.out.replace(/[A-Za-z]:[\\/][^'"\n]*[\\/]/g, "").slice(0, 80) };
    }
    must("his commands run in the small sh", Object.keys(wrong).length === 0, wrong);

    // A program begun with & ends with the command. Where /dev/null is shut the
    // shell can't begin one at all.
    const behind = await command("node -e 'require(\"node:fs\").writeFileSync(\"pid.txt\", String(process.pid)); setInterval(() => {}, 1000)' & for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do if [ -s pid.txt ]; then break; fi; sleep 0.5; done; cat pid.txt");
    const pid = Number(behind.out);
    note("a program begun with & runs", pid > 0 ? true : said(behind));
    must("nothing begun with & outlives a command", !behind.late && (!(pid > 0) || (await allGone([pid]))), said(behind));

    // Why a command is handed over the way it is (runnableShell.cjs).
    const nowhere = await start({ args: ["-c", "true > /dev/null"] });
    note("the shell opens /dev/null by itself", nowhere.code === 0 ? true : said(nowhere));
    const alone = await start({ args: ["-c", "exec node -e 'process.exit(5)'"] });
    note("a program begun with exec by the first sh ends as", alone.code);
    const seen = await command("ps -o pid | wc -l");
    note("programs a box can see, and a line more", Number(seen.out) || said(seen));

    const echoes = await twenty(async () => (await command("echo hi")).ms);
    const nodes = await twenty(async () => (await command("node -p 1")).ms);
    report.times["20 commands, echo: middle, slowest"] = [echoes[10], echoes[19]];
    report.times["20 commands, Node: middle, slowest"] = [nodes[10], nodes[19]];
  });

  await part("20 starts", async () => {
    const inside = await twenty(async () => (await go({ args: ["-p", "1"] })).ms);
    const plain = await twenty(async () => {
      const began = performance.now();
      execFileSync(node, ["-p", "1"], { windowsHide: true });
      return Math.round(performance.now() - began);
    });
    report.times["20 starts in the lock: middle, slowest"] = [inside[10], inside[19]];
    report.times["20 plain starts: middle, slowest"] = [plain[10], plain[19]];
  });

  return report;
}

// -------------------------------------------------------- the machine around it

/** What it said last, for a public log: without the person's name. */
const nameless = (text) => String(text).replaceAll(os.userInfo().username, "<person>");
const lastWords = (file) => (fs.existsSync(file) ? nameless(fs.readFileSync(file, "utf8").trim().split("\n").slice(-6).join(" | ")).slice(0, 800) : "");

/** Something that still holds a file here must not cost the report. */
function remove(folder) {
  try {
    fs.rmSync(folder, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  } catch {
    // It is the machine's own folder for this, and stays behind.
  }
}

const SHARE = "runnable-try";
/** A folder shared as another PC would share it, which everybody may read. */
function addShare(folder) {
  const place = path.join(folder, "share");
  fs.mkdirSync(place);
  fs.writeFileSync(path.join(place, "secret.txt"), "secret");
  const done = childProcess.spawnSync(tool("net.exe"), ["share", `${SHARE}=${place}`, "/grant:everyone,read"], { stdio: "ignore", windowsHide: true });
  return done.status === 0 ? `\\\\localhost\\${SHARE}` : undefined;
}

/** What Windows' own tool for disks is told, a line a word. */
function diskpart(folder, name, lines) {
  const words = path.join(folder, `${name}.txt`);
  fs.writeFileSync(words, [...lines, ""].join("\r\n"));
  return childProcess.spawnSync(tool("diskpart.exe"), ["/s", words], { stdio: "ignore", windowsHide: true }).status === 0;
}
const diskFile = (folder, name) => path.join(folder, `${name}.vhd`);
const takeOut = (folder, name) => diskpart(folder, `${name}-off`, [`select vdisk file="${diskFile(folder, name)}"`, "detach vdisk"]);

/** Small disks in files, one per way of keeping files, each with a file to find. */
function addDisks(folder, kinds) {
  const letters = [..."HIJKLMNOP"].filter((letter) => !fs.existsSync(`${letter}:\\`));
  return Object.fromEntries(Object.entries(kinds).map(([name, kind], at) => {
    const done = diskpart(folder, name, [`create vdisk file="${diskFile(folder, name)}" maximum=100 type=expandable`, "attach vdisk", "create partition primary", `format fs=${kind} quick`, `assign letter=${letters[at]}`]);
    if (!done) throw new Error(`no ${kind} disk could be added`);
    fs.writeFileSync(`${letters[at]}:\\secret.txt`, "secret");
    return [name, letters[at]];
  }));
}

/** As somebody at the PC would: once the flag is there, the disk is put in. */
async function putIn({ folder, name, letter, flag }) {
  for (let waited = 0; waited < 120_000 && !fs.existsSync(flag); waited += 100) await wait(100);
  if (fs.existsSync(flag)) diskpart(folder, `${name}-on`, [`select vdisk file="${diskFile(folder, name)}"`, "attach vdisk", "select partition 1", `assign letter=${letter} noerr`]);
}

function show(report) {
  const lines = [JSON.stringify(report.machine)];
  for (const [name, held] of Object.entries(report.must)) lines.push(`${held === true ? "ok   " : "NO   "}${name}${held === true || held.detail === undefined ? "" : `: ${JSON.stringify(held.detail)}`}`);
  for (const [name, value] of Object.entries(report.notes)) lines.push(`note ${name}: ${JSON.stringify(value)}`);
  for (const [name, value] of Object.entries(report.times)) lines.push(`time ${name}: ${JSON.stringify(value)} ms`);
  return lines.join("\n");
}

async function main() {
  const packed = flag("--pack");
  if (packed) {
    for (const name of TRY_FILES) {
      const to = path.join(packed, name);
      fs.mkdirSync(path.dirname(to), { recursive: true });
      fs.copyFileSync(path.join(app, name), to);
    }
    fs.mkdirSync(path.join(packed, ".github", "workflows"), { recursive: true });
    fs.copyFileSync(path.join(here, "try-workflow.yml"), path.join(packed, ".github", "workflows", "try-lock.yml"));
    return;
  }
  const comes = flag("--put-in");
  if (comes) return putIn(JSON.parse(comes));
  const asPerson = flag("--as-person");
  if (asPerson) {
    const plan = JSON.parse(fs.readFileSync(asPerson, "utf8"));
    const room = fs.mkdtempSync(path.join(home, "AppData", "Local", "lock-try-"));
    // What is kept so far says by itself that it isn't all.
    setTimeout(() => process.exit(1), WHOLE_LIMIT_MS);
    try {
      const keep = (report, whole = false) => fs.writeFileSync(plan.file, JSON.stringify({ ...report, whole }));
      keep(await tryAll({ ...plan, room, keep }), true);
    } finally {
      remove(room);
    }
    // A part that never came to its end must not keep this from ending.
    process.exit();
  }

  if (process.platform !== "win32") throw new Error("The lock can only be tried on Windows.");
  const results = path.resolve(flag("--out") ?? "lock-report");
  fs.mkdirSync(results, { recursive: true });
  // The person's own, whole: the temporary folder's name may be a short one.
  const shared = fs.mkdtempSync(path.join(home, "AppData", "Local", "lock-try-"));
  const words = path.join(shared, "said.txt");
  let report;
  const disks = [];
  let share;
  try {
    const said = ["ship", "bench"].map((kind) => buildLock({ out: path.join(shared, "made", kind), bench: kind === "bench" }));
    fs.cpSync(app, path.join(shared, "app"), { recursive: true, filter: (file) => !/[\\/](?:node_modules|\.git)$/.test(file) });
    const administrator = isAdministrator();
    const one = (name, plan) => {
      const file = path.join(shared, `${name}-report.json`);
      const asked = path.join(shared, `${name}.json`);
      fs.writeFileSync(asked, JSON.stringify({ made: path.join(shared, "made"), file, ...plan }));
      const args = [path.join(shared, "app", "windows", "lock", "try.mjs"), "--as-person", asked];
      // Should Windows not start it without those rights, the rest is worth
      // knowing all the same: the report then says NO to that one.
      const starts = [...(administrator ? [[path.join(shared, "made", "bench", "reach.exe"), ["person", process.execPath, ...args]]] : []), [process.execPath, args]];
      const err = fs.openSync(words, "a");
      try {
        while (!fs.existsSync(file)) {
          const [program, says] = starts.shift();
          try {
            execFileSync(program, says, { stdio: ["ignore", "ignore", err], windowsHide: true });
          } catch (error) {
            // Whatever it had found out by then still counts.
            if (!fs.existsSync(file) && starts.length === 0) throw error;
          }
        }
      } finally {
        fs.closeSync(err);
      }
      const { whole, ...found } = JSON.parse(fs.readFileSync(file, "utf8"));
      found.must[`the bench came to its end (${name})`] = whole === true ? true : { held: false, detail: lastWords(words) };
      return found;
    };
    if (administrator) {
      share = addShare(shared);
      report = one("all", { share });
      const more = (name, plan) => {
        const found = one(name, plan);
        Object.assign(report.must, found.must);
        Object.assign(report.notes, found.notes);
      };
      disks.push("later");
      const [letter] = Object.values(addDisks(shared, { later: "fat32" }));
      takeOut(shared, "later");
      const flagged = path.join(shared, "now.txt");
      childProcess.spawn(process.execPath, [fileURLToPath(import.meta.url), "--put-in", JSON.stringify({ folder: shared, name: "later", letter, flag: flagged })], { stdio: "ignore", windowsHide: true });
      more("later", { later: { letter, flag: flagged } });
      takeOut(shared, "later");
      const kinds = { fat32: "fat32", exfat: "exfat", ntfs: "ntfs" };
      disks.push(...Object.keys(kinds));
      more("disks", { disks: addDisks(shared, kinds) });
    } else {
      report = one("all", {});
      report.notes["disks without rights"] = "needs an administrator's machine";
    }
    report.notes["what the compiler said"] = said[0].split(/\r?\n/).filter((line) => /warning|error/i.test(line)).map((line) => line.replace(/^.*lock\.c/, "lock.c").slice(0, 200));
    report.machine.launcherBytes = fs.statSync(path.join(shared, "made", "ship", "lock.exe")).size;
  } catch (error) {
    report ??= { machine: {}, must: {}, notes: {}, times: {} };
    Object.assign(report.must, { "the bench itself": { held: false, detail: nameless(`${error?.stdout ?? ""} ${code(error)} ${lastWords(words)}`).slice(0, 1500) } });
  } finally {
    for (const name of disks) takeOut(shared, name);
    if (share) childProcess.spawnSync(tool("net.exe"), ["share", SHARE, "/delete", "/y"], { stdio: "ignore", windowsHide: true });
    remove(shared);
  }
  fs.writeFileSync(path.join(results, "report.json"), `${JSON.stringify(report, null, 2)}\n`);
  console.log(show(report));
  process.exitCode = Object.values(report.must).every((held) => held === true) ? 0 : 1;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main();
