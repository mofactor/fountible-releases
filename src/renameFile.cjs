/* eslint-disable @typescript-eslint/no-require-imports */
// A rename that Windows may hold up. There a virus scanner or the search
// indexer holds a file it just saw for a moment (EPERM, EACCES, EBUSY), so the
// rename is tried again after a short wait, a few times. Anywhere else, and for
// any other error, the first answer stands.

const fs = require("node:fs");

const RENAME_WAITS_MS = Object.freeze([10, 20, 40, 80, 160, 320, 640]);
/** The faults of a file or a folder that somebody else has open. */
const HELD_UP = new Set(["EPERM", "EACCES", "EBUSY"]);
/** How many of those waits the app itself may stand still for. */
const WAITS_STANDING = 5;

async function renameFile(from, to, platform = process.platform) {
  for (let attempt = 0; ; attempt += 1) {
    try {
      await fs.promises.rename(from, to);
      return;
    } catch (error) {
      if (platform !== "win32" || !HELD_UP.has(error?.code) || attempt >= RENAME_WAITS_MS.length) throw error;
      await new Promise((resolve) => setTimeout(resolve, RENAME_WAITS_MS[attempt]));
    }
  }
}

/** For the few places that need it done before they go on. */
function renameFileSync(from, to, platform = process.platform) {
  for (let attempt = 0; ; attempt += 1) {
    try {
      fs.renameSync(from, to);
      return;
    } catch (error) {
      if (platform !== "win32" || !HELD_UP.has(error?.code) || attempt >= WAITS_STANDING) throw error;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, RENAME_WAITS_MS[attempt]);
    }
  }
}

module.exports = { HELD_UP, renameFile, renameFileSync };
