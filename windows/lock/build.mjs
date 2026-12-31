// Makes the Windows lock (lock.c) and puts it, with what every Node in it
// loads first (start.cjs, and pipes.c for that), into one folder:
// `resources/lock` of the app.
//
// On Windows it is Microsoft's compiler, which GitHub's machine has. On any
// other machine a Zig named in LOCK_ZIG makes one to look at, never to ship.
//
// For the bench (try.mjs) the folder also gets reach.exe (reach.c), the bench's
// own hands on Windows. Nothing of that is in the app.
//
//   node windows/lock/build.mjs <folder> [--bench]

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));

/** What the folder holds; the app looks for these names. */
export const LOCK_FILES = Object.freeze(["lock.exe", "pipes.node", "start.cjs"]);

const LOCK = Object.freeze({ name: "lock", file: "lock.exe", libraries: ["advapi32", "gdi32", "user32", "userenv", "ws2_32"] });
/** Loaded into Node, so no program of its own. */
const PIPES = Object.freeze({ name: "pipes", file: "pipes.node", loaded: true, libraries: [] });
/** The bench's own (reach.c). */
const REACH = Object.freeze({ name: "reach", file: "reach.exe", libraries: ["advapi32", "dnsapi", "iphlpapi", "ole32", "oleaut32", "shell32", "user32", "winspool", "ws2_32"] });

/** The start of the commands that set up Microsoft's compiler, or an error. */
function vcvars() {
  const installer = path.join(process.env["ProgramFiles(x86)"] ?? "C:\\Program Files (x86)", "Microsoft Visual Studio", "Installer", "vswhere.exe");
  const place = execFileSync(installer, ["-latest", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath"], { encoding: "utf8" })
    .trim()
    .split(/\r?\n/)[0];
  const file = path.join(place, "VC", "Auxiliary", "Build", "vcvars64.bat");
  if (!place || !fs.existsSync(file)) throw new Error("This machine has no Microsoft C compiler for 64-bit Windows.");
  return file;
}

/** What lock.c's `walk` may need at the bottom of the deepest folder Windows can name. Only asked for, not used up. */
const STACK_BYTES = 64 * 1024 * 1024;

/** The words for Microsoft's compiler: every guard it has, no other library. */
export const clWords = ({ exe, objects, bench, program = LOCK }) => [
  "/nologo", "/std:c11", "/utf-8", "/W4", "/O1", "/MT", "/GS", "/guard:cf", "/DUNICODE", "/D_UNICODE",
  ...(bench ? ["/DLOCK_BENCH"] : []),
  `/Fo${objects}\\`, `/Fe${exe}`, path.join(here, `${program.name}.c`),
  "/link",
  // No console, and so no window of one, whoever starts it.
  ...(program.loaded ? ["/DLL", `/IMPLIB:${objects}\\${program.name}.lib`] : ["/SUBSYSTEM:WINDOWS", "/ENTRY:wmainCRTStartup", `/STACK:${STACK_BYTES}`]),
  "/DYNAMICBASE", "/HIGHENTROPYVA", "/NXCOMPAT", "/GUARD:CF", "/CETCOMPAT", "/INCREMENTAL:NO", "/Brepro",
  // Its own libraries come from Windows' folder only, not from next to it.
  "/DEPENDENTLOADFLAG:0x800",
  ...program.libraries.map((name) => `${name}.lib`),
];

/**
 * @param {{ out: string, bench?: boolean }} options `bench` is for try.mjs
 *   only: that one can leave a part of the lock out, to see what it is for.
 * @returns {string | null} what the compiler said, or null: no compiler here
 */
export function buildLock({ out, bench = false }) {
  const zig = process.env.LOCK_ZIG;
  if (process.platform !== "win32" && !zig) return null;
  fs.mkdirSync(out, { recursive: true });
  const said = [LOCK, PIPES, ...(bench ? [REACH] : [])].map((program) => compile({ program, exe: path.join(out, program.file), bench, zig })).join("");
  fs.copyFileSync(path.join(here, "start.cjs"), path.join(out, "start.cjs"));
  return said;
}

/** Makes one program, and gives back what the compiler said. */
function compile({ program, exe, bench, zig }) {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "lock-"));
  try {
    if (process.platform === "win32") {
      // The set-up is a batch file, so the whole is one: its words are paths of
      // this machine and the fixed ones above.
      const file = path.join(work, "make.cmd");
      fs.writeFileSync(file, ["@echo off", "chcp 65001 >nul", `call "${vcvars()}" >nul || exit /b 1`, `cl ${clWords({ exe, objects: work, bench, program }).map((word) => (/\s/.test(word) ? `"${word.replace(/\\$/, "\\\\")}"` : word)).join(" ")}`, ""].join("\r\n"));
      return execFileSync("cmd.exe", ["/d", "/c", file], { cwd: work, encoding: "utf8" });
    }
    return execFileSync(
      zig,
      ["cc", "-target", "x86_64-windows-gnu", "-std=c11", "-Wall", "-Wextra", "-O2", ...(program.loaded ? ["-shared"] : ["-municode", "-Wl,--subsystem,windows", `-Wl,--stack,${STACK_BYTES}`]), ...(bench ? ["-DLOCK_BENCH"] : []),
        "-o", exe, path.join(here, `${program.name}.c`), ...program.libraries.map((name) => `-l${name}`)],
      { cwd: work, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
    );
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [, , out, more] = process.argv;
  if (!out) throw new Error("Name the folder it goes to.");
  const said = buildLock({ out: path.resolve(out), bench: more === "--bench" });
  console.log(said === null ? "No compiler for Windows on this machine: nothing made." : `${said}Made ${LOCK_FILES.join(" and ")}.`);
}
