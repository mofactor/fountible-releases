/* eslint-disable @typescript-eslint/no-require-imports */
// Run locally: the tools an Astro or Next.js site needs on this computer, kept
// in the app's own data folder and nowhere else (contract 19, 4.4 rule 1).
//
//   <userData>/local-site-tools/
//     npm-<version>/  npm itself: downloaded once from the registry, refused
//                     unless its bytes match the sha512 pinned below, then
//                     unpacked here (plain files and folders only: no link,
//                     nothing outside this folder)
//     bin/            macOS scripts that run the app's own binary as Node
//     node-only/      the `node` script of bin/ alone: the whole PATH folder
//                     of a person's own site the app starts (contract 25),
//                     which may never find a package manager
//     node-<version>-<arch>/   Windows node.exe and npm/npx command files.
//                     Both platforms launch the CLI scripts directly.
//     shell-<version>/   Windows, sh.exe alone: what Bro's commands for a full
//                     app run in (contract 37)
//     npm-cache/      npm's cache, shared by every site (never ~/.npm)
//     home/           HOME for the tools: what npm, Astro and Next.js keep
//                     for themselves lands here, never in the person's home
//     tmp/            TMPDIR for the tools
//
// Nothing here starts a program: the scripts in bin/ are written, never run.
// The project's programs are localSiteProject.cjs's.
//
// No Electron import: main hands in the binary and the folder.

const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const https = require("node:https");
const path = require("node:path");
const { pipeline } = require("node:stream/promises");
const zlib = require("node:zlib");
const { WINDOWS_NAMES } = require("./localSitePaths.cjs");

const fsp = fs.promises;

/** The npm the app runs, pinned with its integrity as the registry gives it. */
const NPM_TOOL = Object.freeze({
  version: "11.21.3",
  url: "https://registry.npmjs.org/npm/-/npm-11.21.3.tgz",
  integrity: "sha512-5Cf+jE+XctbhH/zjOOqXC+ity7eec/Tkk4Ql38tf6w+1htp2wYPHmE4c1R1Es3DY227Ac14+SLrlYJwkBicbTg==",
});

// Child processes on Windows need a real node.exe on PATH. A .cmd cannot
// stand in for an executable when a framework spawns Node without a shell.
// Pin the executable hashes from https://nodejs.org/dist/v24.24.0/SHASUMS256.txt.
const NODE_VERSION = "24.24.0";
const NODE_HASHES = Object.freeze({
  x64: "48d1892809ac34d21aed7b21b3fbf6d6a4273b34a6637215e02f2d8fcefcb38e",
  arm64: "d195496fd982b3eb399836039a4e94a110c887aa500d33ac3e4c0a4f347de096",
});
const MAX_NODE_BYTES = 128 * 1024 * 1024;

function windowsNode(arch) {
  if (!Object.hasOwn(NODE_HASHES, arch)) throw new ToolsError("tools", "architecture");
  return {
    url: `https://nodejs.org/dist/v${NODE_VERSION}/win-${arch}/node.exe`,
    sha256: NODE_HASHES[arch],
  };
}

// What Bro's commands for a full app run in on Windows, which has no sh of its
// own: busybox-w32, one program that is a small sh and the usual tools beside
// it (ls, grep, sed, find …). The maker's 64-bit build that knows every letter
// of a file's name; the hash is the maker's too, from
// https://frippery.org/files/busybox/SHA256SUM. Raise both together, and look
// at runnableShell.cjs, which knows this version's ways.
const SHELL_VERSION = "FRP-6354-g5f09fb446";
const SHELL_HASH = "36b266923fc5765b42f5f981319f39568498fba60b53ccf26e8fc1e575e2a9a9";
const MAX_SHELL_BYTES = 8 * 1024 * 1024;
// The maker's site is a small one, and turns some networks away (it answered
// GitHub's machines "403" three times out of four). Chocolatey has the maker's
// plain build of the same version, in a zip: all the same tools, only names of
// files in letters this PC's language doesn't have go wrong in it.
const SPARE_SHELL = Object.freeze({
  url: "https://packages.chocolatey.org/busybox.6354.0.0.nupkg",
  entry: "tools/busybox64.exe",
  sha256: "95343c871869cc0ab57ecec26b2f9af0370eb9c954f7e5ddd017163e4e0d09a0",
});

/** One file for both kinds of PC: Windows 11 on ARM runs x64 programs. */
function windowsShell(arch) {
  if (!Object.hasOwn(NODE_HASHES, arch)) throw new ToolsError("tools", "architecture");
  return { url: `https://frippery.org/files/busybox/busybox-w64u-${SHELL_VERSION}.exe`, sha256: SHELL_HASH, spare: SPARE_SHELL };
}

/** In the app's data folder. */
const TOOLS_DIR = "local-site-tools";
const BIN_DIR = "bin";
/** A folder that holds the `node` script and nothing else (contract 25). */
const NODE_ONLY_DIR = "node-only";
const CACHE_DIR = "npm-cache";
const HOME_DIR = "home";
const TMP_DIR = "tmp";
const NPM_PREFIX = "npm-";
const NODE_COPY = /^node-\d+\.\d+\.\d+-(?:x64|arm64)$/;
const SHELL_PREFIX = "shell-";
const SHELL_COPY = /^shell-FRP-\d+-g[a-f0-9]+(?:-plain)?$/;
/** An npm copy of the app's own, finished or cut short: what a tidy may remove. */
const NPM_COPY = /^npm-\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?(?:\.partial-[a-f0-9]{12})?$/;
/** Written into an unpacked npm last, before it is renamed into place. */
const MARK_NAME = ".fountible-tool.json";

/** Sizes the download may have (npm is about 3 MB packed, 13 MB unpacked). */
const MAX_DOWNLOAD_BYTES = 50 * 1024 * 1024;
const MAX_UNPACKED_BYTES = 120 * 1024 * 1024;
const MAX_ENTRIES = 10000;
const MAX_ENTRY_PATH = 1024;
const DOWNLOAD_MS = 120 * 1000;
const IDLE_MS = 30 * 1000;
const MAX_REDIRECTS = 3;

/** The system's own folders: what the tools may find after the shims. */
const SYSTEM_PATH = Object.freeze(["/usr/bin", "/bin", "/usr/sbin", "/sbin"]);
/** Plain facts about the PC a person's own project may look at. */
const WINDOWS_FACTS = Object.freeze([
  "USERNAME",
  "OS",
  "PROCESSOR_ARCHITECTURE",
  "NUMBER_OF_PROCESSORS",
  "ProgramFiles",
  "ProgramFiles(x86)",
  "ProgramData",
]);
/** What the tools keep of the app's own environment. Nothing that names an
 *  AI agent, a terminal, a shell or a login. */
const KEPT_ENV = Object.freeze(["USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE", "__CF_USER_TEXT_ENCODING"]);

/** Network failures: the computer is not online (or the registry can't be
 *  reached), as opposed to something wrong with the tool. */
const OFFLINE_CODES = new Set([
  "ENOTFOUND",
  "EAI_AGAIN",
  "ECONNREFUSED",
  "ECONNRESET",
  "ETIMEDOUT",
  "ENETUNREACH",
  "EHOSTUNREACH",
  "ENETDOWN",
  "ECONNABORTED",
  "EPIPE",
]);

/** Why the tools could not be had: "offline" (no way to the registry) or
 *  "tools" (anything else: a wrong download, a folder that can't be used). */
class ToolsError extends Error {
  constructor(reason, detail) {
    super(`local site tools: ${reason}${detail ? ` (${detail})` : ""}`);
    this.reason = reason;
    this.detail = detail;
  }
}

// ------------------------------------------------------------------ download

/**
 * The bytes at `url` (http or https; a redirect only to https, or to the
 * same kind for a test's local server), at most `maxBytes`, within
 * `timeoutMs` in all and `idleMs` between pieces. A network failure throws a
 * ToolsError "offline"; anything else a ToolsError "tools".
 */
function fetchBytes(url, { maxBytes = MAX_DOWNLOAD_BYTES, timeoutMs = DOWNLOAD_MS, idleMs = IDLE_MS, file } = {}) {
  const deadline = Date.now() + timeoutMs;
  const attempt = (address, redirects) =>
    new Promise((resolve, reject) => {
      let parsed;
      try {
        parsed = new URL(address);
      } catch {
        reject(new ToolsError("tools", "address"));
        return;
      }
      const client = parsed.protocol === "https:" ? https : parsed.protocol === "http:" ? http : null;
      if (client === null) {
        reject(new ToolsError("tools", "address"));
        return;
      }
      let settled = false;
      const finish = (error, value) => {
        if (settled) return;
        settled = true;
        clearTimeout(whole);
        if (error) reject(error);
        else resolve(value);
      };
      const request = client.get(parsed, { headers: { "user-agent": "node", accept: "application/octet-stream" } }, (response) => {
        const status = response.statusCode ?? 0;
        if (status >= 300 && status < 400 && typeof response.headers.location === "string") {
          response.resume();
          let next;
          try {
            next = new URL(response.headers.location, parsed);
          } catch {
            finish(new ToolsError("tools", "redirect"));
            return;
          }
          const allowed = next.protocol === "https:" || next.protocol === parsed.protocol;
          if (redirects >= MAX_REDIRECTS || !allowed) {
            finish(new ToolsError("tools", "redirect"));
            return;
          }
          attempt(next.href, redirects + 1).then(
            (value) => finish(null, value),
            (error) => finish(error),
          );
          return;
        }
        if (status !== 200) {
          response.resume();
          finish(new ToolsError(status >= 500 ? "offline" : "tools", `status ${status}`));
          return;
        }
        const declared = Number(response.headers["content-length"]);
        if (Number.isFinite(declared) && declared > maxBytes) {
          response.destroy();
          finish(new ToolsError("tools", "too-big"));
          return;
        }
        // Stream the larger Windows runtime straight to a temporary file.
        if (file) {
          async function* limited(source) {
            let size = 0;
            for await (const piece of source) {
              size += piece.length;
              if (size > maxBytes) throw new ToolsError("tools", "too-big");
              yield piece;
            }
          }
          pipeline(response, limited, fs.createWriteStream(file, { flags: "wx", mode: 0o700 })).then(
            () => finish(null),
            (error) => finish(networkError(error)),
          );
          return;
        }
        const pieces = [];
        let size = 0;
        response.on("data", (piece) => {
          size += piece.length;
          if (size > maxBytes) {
            finish(new ToolsError("tools", "too-big"));
            response.destroy();
            return;
          }
          pieces.push(piece);
        });
        response.on("end", () => finish(null, Buffer.concat(pieces, size)));
        response.on("error", (error) => finish(networkError(error)));
        response.on("aborted", () => finish(new ToolsError("offline", "aborted")));
      });
      request.setTimeout(idleMs, () => request.destroy(Object.assign(new Error("idle"), { code: "ETIMEDOUT" })));
      request.on("error", (error) => finish(networkError(error)));
      const whole = setTimeout(
        () => request.destroy(Object.assign(new Error("too slow"), { code: "ETIMEDOUT" })),
        Math.max(1, deadline - Date.now()),
      );
      whole.unref?.();
    });
  return attempt(url, 0);
}

function networkError(error) {
  if (error instanceof ToolsError) return error;
  const code = typeof error?.code === "string" ? error.code : "";
  return new ToolsError(OFFLINE_CODES.has(code) ? "offline" : "tools", code || "network");
}

/** Whether `bytes` are what `integrity` ("sha512-<base64>") names. */
function integrityMatches(bytes, integrity) {
  const match = /^sha512-([A-Za-z0-9+/]+={0,2})$/.exec(String(integrity));
  if (!match) return false;
  const want = Buffer.from(match[1], "base64");
  const got = crypto.createHash("sha512").update(bytes).digest();
  return want.length === got.length && crypto.timingSafeEqual(want, got);
}

// ------------------------------------------------------------------- unpack

function textField(block, start, length) {
  const end = block.indexOf(0, start);
  return block.toString("utf8", start, end === -1 || end > start + length ? start + length : end);
}

function octalField(block, start, length) {
  // A size this large would be written in base 256: never in npm's own package.
  if (block[start] & 0x80) throw new ToolsError("tools", "tar-size");
  const text = textField(block, start, length).replace(/[\s\0]+$/g, "").trim();
  if (text === "") return 0;
  if (!/^[0-7]+$/.test(text)) throw new ToolsError("tools", "tar-number");
  return Number.parseInt(text, 8);
}

function checksumOk(block) {
  const stored = octalField(block, 148, 8);
  let sum = 0;
  for (let index = 0; index < 512; index += 1) sum += index >= 148 && index < 156 ? 0x20 : block[index];
  return sum === stored;
}

/** The records of a pax header: only the path and the size are read. */
function paxFields(body) {
  const fields = {};
  let at = 0;
  while (at < body.length) {
    const space = body.indexOf(0x20, at);
    if (space === -1) break;
    const length = Number.parseInt(body.toString("utf8", at, space), 10);
    if (!Number.isSafeInteger(length) || length <= 0 || at + length > body.length) {
      throw new ToolsError("tools", "tar-pax");
    }
    const record = body.toString("utf8", space + 1, at + length - 1);
    const equals = record.indexOf("=");
    if (equals > 0) fields[record.slice(0, equals)] = record.slice(equals + 1);
    at += length;
  }
  return fields;
}

/**
 * A packed path made safe to write under the folder, as its parts; null for
 * the package's own top folder. Everything must sit under `package/`; no part
 * may be empty, `.` or `..`, and no backslash, control character or leading
 * slash is taken. Windows also reserves device names, streams and names
 * ending in dots or spaces. Any invalid part refuses the whole package.
 */
function entryParts(name) {
  if (typeof name !== "string" || name.length === 0 || name.length > MAX_ENTRY_PATH) {
    throw new ToolsError("tools", "tar-path");
  }
  if (name.includes("\\") || /[\u0000-\u001f\u007f]/.test(name) || name.startsWith("/")) {
    throw new ToolsError("tools", "tar-path");
  }
  const parts = name.split("/");
  if (parts[parts.length - 1] === "") parts.pop();
  if (parts[0] !== "package") throw new ToolsError("tools", "tar-path");
  parts.shift();
  for (const part of parts) {
    if (!part || part.length > 255 || /[<>:"|?*]|[. ]$/.test(part) || WINDOWS_NAMES.test(part)) {
      throw new ToolsError("tools", "tar-path");
    }
  }
  return parts.length === 0 ? null : parts;
}

/**
 * Every entry of a tar archive (`bytes`, already unzipped), in order:
 * `{ kind: "file" | "folder", parts, mode, body }`. Only plain files and
 * folders: a link (hard or symbolic), a device or anything else refuses the
 * whole archive.
 */
function tarEntries(bytes) {
  const entries = [];
  let offset = 0;
  let pax = null;
  let longName = null;
  let total = 0;
  while (offset + 512 <= bytes.length) {
    const block = bytes.subarray(offset, offset + 512);
    if (block.every((byte) => byte === 0)) break;
    if (!checksumOk(block)) throw new ToolsError("tools", "tar-checksum");
    const type = block[156] === 0 ? "0" : String.fromCharCode(block[156]);
    let size = octalField(block, 124, 12);
    if (pax !== null && typeof pax.size === "string" && /^\d+$/.test(pax.size)) size = Number(pax.size);
    const bodyStart = offset + 512;
    const bodyEnd = bodyStart + size;
    if (!Number.isSafeInteger(size) || bodyEnd > bytes.length) throw new ToolsError("tools", "tar-size");
    const body = bytes.subarray(bodyStart, bodyEnd);
    offset = bodyStart + Math.ceil(size / 512) * 512;

    if (type === "x") {
      pax = paxFields(body);
      continue;
    }
    if (type === "g") continue;
    if (type === "L") {
      longName = textField(body, 0, body.length);
      continue;
    }
    const magic = block.toString("latin1", 257, 262);
    const prefix = magic === "ustar" ? textField(block, 345, 155) : "";
    const own = textField(block, 0, 100);
    const name = pax?.path ?? longName ?? (prefix ? `${prefix}/${own}` : own);
    pax = null;
    longName = null;

    if (type !== "0" && type !== "7" && type !== "5") throw new ToolsError("tools", `tar-type-${type}`);
    const parts = entryParts(name);
    if (entries.length >= MAX_ENTRIES) throw new ToolsError("tools", "tar-count");
    if (parts === null) continue;
    if (type === "5") {
      entries.push({ kind: "folder", parts, mode: 0o755, body: null });
      continue;
    }
    total += size;
    if (total > MAX_UNPACKED_BYTES) throw new ToolsError("tools", "tar-size");
    entries.push({ kind: "file", parts, mode: octalField(block, 100, 8), body });
  }
  return entries;
}

/**
 * Unpack npm's package (`tgz`, checked already) into `folder`, which must not
 * exist yet: every file a new file in a new folder, nothing outside it.
 */
async function unpackInto(tgz, folder) {
  let tar;
  try {
    tar = zlib.gunzipSync(tgz, { maxOutputLength: MAX_UNPACKED_BYTES + 1024 * 1024 });
  } catch {
    throw new ToolsError("tools", "gzip");
  }
  const entries = tarEntries(tar);
  if (!entries.some((entry) => entry.kind === "file" && entry.parts.join("/") === "bin/npm-cli.js")) {
    throw new ToolsError("tools", "not-npm");
  }
  await fsp.mkdir(folder, { mode: 0o755 });
  const made = new Set([folder]);
  const within = (parts) => {
    const target = path.join(folder, ...parts);
    const relative = path.relative(folder, target);
    if (relative === "" || relative.startsWith("..") || path.isAbsolute(relative)) throw new ToolsError("tools", "tar-path");
    return target;
  };
  const ensureFolder = async (target) => {
    if (made.has(target)) return;
    await ensureFolder(path.dirname(target));
    await fsp.mkdir(target, { mode: 0o755 }).catch((error) => {
      if (error?.code !== "EEXIST") throw error;
    });
    const stat = await fsp.lstat(target);
    if (!stat.isDirectory()) throw new ToolsError("tools", "tar-path");
    made.add(target);
  };
  for (const entry of entries) {
    const target = within(entry.parts);
    if (entry.kind === "folder") {
      await ensureFolder(target);
      continue;
    }
    await ensureFolder(path.dirname(target));
    await fsp.writeFile(target, entry.body, { flag: "wx", mode: entry.mode & 0o111 ? 0o755 : 0o644 });
  }
}

// ------------------------------------------------------------------- shims

/** A path in single quotes for a `#!/bin/sh` script. */
function shellQuoted(text) {
  if (/[\u0000\n\r]/.test(text)) throw new ToolsError("tools", "path");
  return `'${String(text).replace(/'/g, "'\\''")}'`;
}

/** The three scripts in bin/, by name. */
function shimTexts({ binary, npmFolder, cache }) {
  const head = "#!/bin/sh\n# Fountible, Run locally: the app's own binary as Node.\nELECTRON_RUN_AS_NODE=1\nexport ELECTRON_RUN_AS_NODE\n";
  const npmHead = `${head}npm_config_cache=${shellQuoted(cache)}\nexport npm_config_cache\n`;
  return {
    node: `${head}exec ${shellQuoted(binary)} "$@"\n`,
    npm: `${npmHead}exec ${shellQuoted(binary)} ${shellQuoted(path.posix.join(npmFolder, "bin", "npm-cli.js"))} "$@"\n`,
    npx: `${npmHead}exec ${shellQuoted(binary)} ${shellQuoted(path.posix.join(npmFolder, "bin", "npx-cli.js"))} "$@"\n`,
  };
}

// --------------------------------------------------------------- environment

/**
 * The whole environment a project's program gets: a few plain facts from the
 * app's own (who is signed in to the computer, the language), HOME and TMPDIR
 * in the app's data folder, PATH with the shims first, the app's binary run
 * as Node, and the three switches the contract names. Nothing that names an
 * AI agent or a terminal ever passes (Astro would move its server into the
 * background if it saw one).
 */
function toolEnv({ shims, home, tmp, from = process.env }) {
  const env = {};
  for (const name of KEPT_ENV) {
    if (typeof from[name] === "string" && from[name] !== "") env[name] = from[name];
  }
  env.HOME = home;
  env.TMPDIR = tmp;
  env.PATH = [shims, ...SYSTEM_PATH].join(path.delimiter);
  env.ELECTRON_RUN_AS_NODE = "1";
  env.NEXT_TELEMETRY_DISABLED = "1";
  env.ASTRO_TELEMETRY_DISABLED = "1";
  env.BROWSER = "none";
  return env;
}

function windowsToolEnv({ shims, home, tmp, cache, from = process.env }) {
  const win = path.win32;
  const get = (key) => Object.entries(from).find(([name]) => name.toLowerCase() === key)?.[1];
  const root = get("systemroot") || get("windir") || "C:\\Windows";
  const system = win.join(root, "System32");
  return {
    SystemRoot: root, windir: root, SystemDrive: win.parse(root).root.slice(0, 2),
    ComSpec: win.join(system, "cmd.exe"), PATHEXT: ".COM;.EXE;.BAT;.CMD",
    Path: [shims, system, root].join(";"),
    HOME: home, USERPROFILE: home, APPDATA: win.join(home, "Roaming"), LOCALAPPDATA: win.join(home, "Local"),
    TEMP: tmp, TMP: tmp, TMPDIR: tmp,
    npm_config_cache: cache, NEXT_TELEMETRY_DISABLED: "1", ASTRO_TELEMETRY_DISABLED: "1", BROWSER: "none",
  };
}

// Only the fixed version is embedded in these files. %~dp0 handles spaces
// and non-ASCII profile paths without passing the path through expansion.
function windowsShims(npmVersion) {
  if (!/^[0-9A-Za-z.-]+$/.test(npmVersion)) throw new ToolsError("tools", "version");
  const script = (name) => [
    "@echo off", "setlocal DisableDelayedExpansion",
    `"%~dp0node.exe" "%~dp0..\\npm-${npmVersion}\\bin\\${name}-cli.js" %*`, "",
  ].join("\r\n");
  return { "npm.cmd": script("npm"), "npx.cmd": script("npx") };
}

async function verified(file, digest, maxBytes) {
  try {
    const stat = await fsp.lstat(file);
    if (!stat.isFile() || stat.size > maxBytes) return false;
    const hash = crypto.createHash("sha256");
    for await (const chunk of fs.createReadStream(file)) hash.update(chunk);
    return hash.digest("hex") === digest;
  } catch {
    return false;
  }
}

/** One file out of a zip, by its whole name. What it holds is checked after. */
function fromZip(zip, name, maxBytes) {
  const wrong = () => new ToolsError("tools", "zip");
  // The list of files is at the end, and the end's own record last.
  const end = zip.lastIndexOf(Buffer.from([0x50, 0x4b, 5, 6]));
  if (end === -1 || end + 22 > zip.length) throw wrong();
  try {
    for (let at = zip.readUInt32LE(end + 16), left = zip.readUInt16LE(end + 10); left > 0; left -= 1) {
      if (zip.readUInt32LE(at) !== 0x02014b50) throw wrong();
      const [way, packed, whole] = [zip.readUInt16LE(at + 10), zip.readUInt32LE(at + 20), zip.readUInt32LE(at + 24)];
      const [named, extra, note] = [28, 30, 32].map((place) => zip.readUInt16LE(at + place));
      if (zip.toString("utf8", at + 46, at + 46 + named) === name) {
        const own = zip.readUInt32LE(at + 42);
        const from = own + 30 + zip.readUInt16LE(own + 26) + zip.readUInt16LE(own + 28);
        const bytes = zip.subarray(from, from + packed);
        if (whole > maxBytes || bytes.length !== packed || (way !== 0 && way !== 8)) throw wrong();
        return way === 0 ? bytes : zlib.inflateRawSync(bytes, { maxOutputLength: maxBytes });
      }
      at += 46 + named + extra + note;
    }
  } catch {
    // A zip that ends in the middle, or isn't one.
  }
  throw wrong();
}

/** One program for Windows at `file`: fetched when it isn't there as its maker
 *  made it. `entry`: its name in the zip that `url` is. `name`: what it is, for
 *  the fault. Whether it was fetched. */
async function ensureProgram(file, { url, sha256, entry }, { name, maxBytes, tmp }) {
  if (await verified(file, sha256, maxBytes)) return false;
  // Startup clears tmp after a crash, including an interrupted download.
  const temp = path.join(tmp, `${name}-${crypto.randomBytes(6).toString("hex")}.partial`);
  try {
    // Node is about 90 MB: half an hour lets a slow line bring it. A dead one ends after IDLE_MS.
    await fetchBytes(url, { file: temp, maxBytes, timeoutMs: 30 * 60_000 });
    if (entry) await fsp.writeFile(temp, fromZip(await fsp.readFile(temp), entry, maxBytes));
    if (!(await verified(temp, sha256, maxBytes))) throw new ToolsError("tools", `${name}-integrity`);
    await fsp.rename(temp, file);
    return true;
  } finally {
    await fsp.rm(temp, { force: true }).catch(() => undefined);
  }
}

// --------------------------------------------------------------------- tools

/** A folder of the app's own that must be a real folder (made when missing). */
async function ownFolder(folder) {
  await fsp.mkdir(folder, { recursive: true, mode: 0o700 });
  const stat = await fsp.lstat(folder);
  if (!stat.isDirectory()) throw new ToolsError("tools", "folder");
}

async function readMark(folder) {
  try {
    const stat = await fsp.lstat(path.join(folder, MARK_NAME));
    if (!stat.isFile() || stat.size > 4096) return null;
    return JSON.parse(await fsp.readFile(path.join(folder, MARK_NAME), "utf8"));
  } catch {
    return null;
  }
}

/** Write `text` to `file` when it differs: a new file renamed over it, so a
 *  program that runs it at that moment gets the old one or the new one. */
async function writeWhenChanged(file, text, mode) {
  try {
    const stat = await fsp.lstat(file);
    if (stat.isFile() && (process.platform === "win32" || (stat.mode & 0o777) === mode) &&
        (await fsp.readFile(file, "utf8")) === text) return;
  } catch {
    // Not there yet.
  }
  const temp = `${file}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  try {
    await fsp.writeFile(temp, text, { flag: "wx", mode });
    await fsp.chmod(temp, mode);
    await fsp.rename(temp, file);
  } catch (error) {
    await fsp.rm(temp, { force: true }).catch(() => undefined);
    throw error;
  }
}

/**
 * The tools of one copy of the app.
 *
 * @param {{
 *   folder: string,                 the tools' own folder (<userData>/local-site-tools)
 *   binary: string,                 the app's own binary on macOS
 *   platform?: string, arch?: string,
 *   runtime?: { url: string, sha256: string },
 *   shell?: { url: string, sha256: string, spare?: { url: string, entry?: string, sha256: string } },
 *   npm?: { version: string, url: string, integrity: string },
 *   fetch?: (url: string) => Promise<Buffer>,
 *   from?: NodeJS.ProcessEnv,       the app's own environment
 * }} options
 */
function createSiteTools({
  folder, binary, npm = NPM_TOOL, fetch = (url) => fetchBytes(url), from = process.env,
  platform = process.platform, arch = process.arch, runtime, shell,
}) {
  const windows = platform === "win32";
  const npmFolder = path.join(folder, `${NPM_PREFIX}${npm.version}`);
  const shims = path.join(folder, windows ? `node-${NODE_VERSION}-${arch}` : BIN_DIR);
  const executable = windows ? path.join(shims, "node.exe") : binary;
  const cache = path.join(folder, CACHE_DIR);
  const home = path.join(folder, HOME_DIR);
  const tmp = path.join(folder, TMP_DIR);
  /** npm being fetched: calls while that is under way share it. */
  let fetching = null;
  // Concurrent project starts share the same writes. On Windows replacing
  // an open command file with an identical one can fail with EPERM.
  let preparing = null;
  const nodeOnly = path.join(folder, NODE_ONLY_DIR);
  let preparingNodeOnly = null;
  const windowsRuntime = windows ? (runtime ?? windowsNode(arch)) : null;
  let fetchingNode = null;
  let preparingShell = null;

  async function npmReady() {
    const mark = await readMark(npmFolder);
    if (mark?.integrity !== npm.integrity) return false;
    try {
      return (await fsp.lstat(path.join(npmFolder, "bin", "npm-cli.js"))).isFile();
    } catch {
      return false;
    }
  }

  /** Download npm, check it, unpack it beside its place, then rename it in. */
  async function getNpm() {
    const bytes = await fetch(npm.url);
    if (!integrityMatches(bytes, npm.integrity)) throw new ToolsError("tools", "integrity");
    const partial = path.join(folder, `${NPM_PREFIX}${npm.version}.partial-${crypto.randomBytes(6).toString("hex")}`);
    try {
      await unpackInto(bytes, partial);
      await fsp.writeFile(
        path.join(partial, MARK_NAME),
        JSON.stringify({ version: npm.version, integrity: npm.integrity }),
        { flag: "wx", mode: 0o644 },
      );
      // An unfinished or older copy in the way goes; it is the app's own.
      await fsp.rm(npmFolder, { recursive: true, force: true });
      await fsp.rename(partial, npmFolder);
    } catch (error) {
      await fsp.rm(partial, { recursive: true, force: true }).catch(() => undefined);
      throw error instanceof ToolsError ? error : new ToolsError("tools", error?.code ?? "unpack");
    }
  }

  /** Retire previous versions only after their replacement is verified. */
  async function tidy(pattern, current) {
    let names = [];
    try {
      names = await fsp.readdir(folder);
    } catch {
      return;
    }
    for (const name of names) {
      if (!pattern.test(name) || name === path.basename(current)) continue;
      await fsp.rm(path.join(folder, name), { recursive: true, force: true }).catch(() => undefined);
    }
  }

  /** npm on disk: downloaded, checked and unpacked once. */
  function haveNpm() {
    fetching ??= (async () => {
      if (await npmReady()) return;
      await getNpm();
      await tidy(NPM_COPY, npmFolder);
    })().finally(() => {
      fetching = null;
    });
    return fetching;
  }

  /** Windows' own Node on disk: fetched and checked once, whoever asks. */
  function haveWindowsNode() {
    fetchingNode ??= (async () => {
      if (await ensureProgram(executable, windowsRuntime, { name: "node", maxBytes: MAX_NODE_BYTES, tmp })) await tidy(NODE_COPY, shims);
    })().finally(() => { fetchingNode = null; });
    return fetchingNode;
  }

  async function prepare() {
    try {
      for (const own of [folder, shims, cache, home, tmp]) await ownFolder(own);
      if (windows) {
        for (const name of ["Local", "Roaming"]) await ownFolder(path.join(home, name));
        await haveWindowsNode();
      }
    } catch (error) {
      throw error instanceof ToolsError ? error : new ToolsError("tools", error?.code ?? "folder");
    }
    const texts = windows ? windowsShims(npm.version) : shimTexts({ binary, npmFolder, cache });
    try {
      for (const [name, text] of Object.entries(texts)) await writeWhenChanged(path.join(shims, name), text, 0o755);
    } catch (error) {
      throw new ToolsError("tools", error?.code ?? "shims");
    }
    return {
      binary: executable,
      npmCli: path.join(npmFolder, "bin", "npm-cli.js"),
      cache,
      env: windows ? windowsToolEnv({ shims, home, tmp, cache, from }) : toolEnv({ shims, home, tmp, from }),
    };
  }

  /**
   * The tools for a person's own site the app starts (contract 25): the app's
   * binary as Node, and a PATH whose one folder of the app's holds the `node`
   * script and nothing else, then the system's own folders. No npm or npx to
   * find, and nothing in the environment names npm, so a framework that
   * installs by itself (Next.js adding TypeScript) finds no package manager
   * of the app's. Run locally's bin/ and environment are not touched.
   * On Windows that folder holds Run locally's own checked node.exe, under a
   * second name for the same file (a copy where the disk can't do that).
   */
  async function prepareNodeOnly() {
    if (windows) return prepareWindowsNodeOnly();
    try {
      await ownFolder(folder);
      await ownFolder(nodeOnly);
      // Anything else in it (a write cut short, a hand edit) goes: the
      // folder is the app's own and holds exactly one script.
      for (const name of await fsp.readdir(nodeOnly)) {
        if (name !== "node") await fsp.rm(path.join(nodeOnly, name), { recursive: true, force: true });
      }
      await writeWhenChanged(path.join(nodeOnly, "node"), shimTexts({ binary, npmFolder, cache }).node, 0o755);
    } catch (error) {
      throw error instanceof ToolsError ? error : new ToolsError("tools", error?.code ?? "shims");
    }
    return { binary: executable, env: toolEnv({ shims: nodeOnly, home, tmp, from }) };
  }

  async function prepareWindowsNodeOnly() {
    const binary = path.join(nodeOnly, "node.exe");
    try {
      for (const own of [folder, tmp, nodeOnly]) await ownFolder(own);
      for (const name of await fsp.readdir(nodeOnly)) {
        if (name !== "node.exe") await fsp.rm(path.join(nodeOnly, name), { recursive: true, force: true });
      }
      if (!(await verified(binary, windowsRuntime.sha256, MAX_NODE_BYTES))) {
        await ownFolder(shims);
        await haveWindowsNode();
        await fsp.rm(binary, { force: true });
        await fsp.link(executable, binary).catch(() => fsp.copyFile(executable, binary, fs.constants.COPYFILE_EXCL));
      }
    } catch (error) {
      throw error instanceof ToolsError ? error : new ToolsError("tools", error?.code ?? "folder");
    }
    const env = windowsToolEnv({ shims: nodeOnly, home, tmp, cache, from });
    for (const name of WINDOWS_FACTS) if (typeof from[name] === "string" && from[name] !== "") env[name] = from[name];
    // Projects ask git which version they are as they start. On a Mac it is
    // among the system's own; here it is where its installer puts it for
    // everyone, a place only an administrator can write to.
    const git = path.join(from.ProgramFiles || "C:\\Program Files", "Git", "cmd");
    if (fs.existsSync(path.join(git, "git.exe"))) env.Path += `;${git}`;
    return { binary, env };
  }

  /** Windows' shell for a full app's commands, alone in its folder: that folder is on their PATH. */
  async function prepareShell() {
    if (!windows) throw new ToolsError("tools", "platform");
    const made = shell ?? windowsShell(arch);
    const own = path.join(folder, `${SHELL_PREFIX}${SHELL_VERSION}`);
    try {
      return await shellIn(own, made);
    } catch (error) {
      // The spare one reads a path in this PC's own letters only: in the folder
      // of a person named "Çağla" it finds nothing.
      if (!made.spare || /[^\x20-\x7e]/.test(folder)) throw error;
      // The maker's own is asked for again at the app's next start.
      return shellIn(`${own}-plain`, made.spare).catch(() => { throw error; });
    }
  }

  async function shellIn(own, source) {
    const file = path.join(own, "sh.exe");
    try {
      for (const place of [folder, tmp, own]) await ownFolder(place);
      for (const name of await fsp.readdir(own)) {
        if (name !== "sh.exe") await fsp.rm(path.join(own, name), { recursive: true, force: true });
      }
      if (await ensureProgram(file, source, { name: "shell", maxBytes: MAX_SHELL_BYTES, tmp })) await tidy(SHELL_COPY, own);
    } catch (error) {
      throw error instanceof ToolsError ? error : new ToolsError("tools", error?.code ?? "folder");
    }
    return { binary: file };
  }

  return {
    folder,
    /**
     * Verify the Windows runtime and prepare the shims. With nothing to
     * install, npm is skipped even if the app pins a newer version.
     * `only: "node"`: the node-only tools of a person's own site instead
     * (prepareNodeOnly), never npm.
     * `only: "shell"`: Windows, the shell for a full app's commands and nothing
     * else (prepareShell); the answer is its `binary`.
     * Throws a ToolsError.
     */
    async ensure({ npm: needNpm = true, only } = {}) {
      if (only === "node") {
        preparingNodeOnly ??= prepareNodeOnly().finally(() => { preparingNodeOnly = null; });
        return preparingNodeOnly;
      }
      if (only === "shell") {
        preparingShell ??= prepareShell().finally(() => { preparingShell = null; });
        return preparingShell;
      }
      preparing ??= prepare().finally(() => { preparing = null; });
      const tools = await preparing;
      if (needNpm) await haveNpm();
      return tools;
    },
    /** Empty the tools' TMPDIR: only while no project's program runs. */
    async clearTemp() {
      let names = [];
      try {
        if (!(await fsp.lstat(tmp)).isDirectory()) return;
        names = await fsp.readdir(tmp);
      } catch {
        return;
      }
      for (const name of names) await fsp.rm(path.join(tmp, name), { recursive: true, force: true }).catch(() => undefined);
    },
  };
}

module.exports = {
  NODE_ONLY_DIR,
  NPM_TOOL,
  TOOLS_DIR,
  KEPT_ENV,
  SYSTEM_PATH,
  ToolsError,
  createSiteTools,
  fetchBytes,
  integrityMatches,
  tarEntries,
  unpackInto,
  shimTexts,
  toolEnv,
  windowsNode,
  windowsShell,
  windowsToolEnv,
};
