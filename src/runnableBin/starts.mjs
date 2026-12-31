// Windows: does Node start in the lock on this PC, and a program of its own from
// there, and is that one heard? The look at the lock itself can't say so
// (windows/lock/lock.c, `probe`): it comes before there is a Node. A PC that
// lets no unknown program load shuts one part of it out (windows/lock/pipes.c).
//
//   node starts.mjs

import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const WORDS = "heard";
if (process.argv[2] === "child") {
  process.stdin.pipe(process.stdout);
} else {
  const child = spawn(process.execPath, [fileURLToPath(import.meta.url), "child"], { stdio: ["pipe", "pipe", "ignore"] });
  let said = "";
  child.stdout.on("data", (chunk) => (said += chunk));
  child.on("error", (error) => process.stdout.write(JSON.stringify({ ok: false, message: String(error.code ?? error.message) })));
  child.on("close", (code) => process.stdout.write(JSON.stringify({ ok: said === WORDS, message: `its program ended with ${code}` })));
  child.stdin.end(WORDS);
}
