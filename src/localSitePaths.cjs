// Run locally, the rules that need no disk: which file paths a site may hold,
// which addresses the local server looks at, what a screen's address is, and
// the name of the folder a file's site goes to. Pure (no Electron import, no
// file access), so every rule is unit-tested directly
// (test/localSitePaths.test.cjs).
//
// The page hands the desktop app a list of files. Nothing in that list is
// taken on trust: a design file can come from a stranger, and these paths are
// joined onto a real folder on the person's computer. One path that breaks a
// rule refuses the whole run.

/** The app's own folder for sites, inside the home folder. One constant: it
 *  may move. */
const SITES_BASE = "Fountible";

/**
 * The kinds of site a run can make: plain pages the app serves itself, or an
 * Astro or a Next.js project the app installs and starts with its own Node
 * (localSiteProject.cjs). Keep the sandboxed preload in sync.
 */
const LOCAL_SITE_KINDS = Object.freeze(["pages", "astro", "next"]);
const PAGES_ONLY = Object.freeze(["pages"]);

/** The kinds this computer can run. */
function localSiteKinds(platform) {
  return platform === "darwin" || platform === "win32" ? LOCAL_SITE_KINDS : PAGES_ONLY;
}

/** The ending of the file a screen's page is, per kind: its route's `path`
 *  in a commit (an Astro page, a Next.js page, or a plain page). */
const PAGE_ENDINGS = Object.freeze({ pages: ".html", astro: ".astro", next: ".tsx" });

/** Sizes one run may have. */
const LIMITS = Object.freeze({
  /** One file. */
  fileBytes: 50 * 1024 * 1024,
  /** One `put` call that carries more than one file. A single file larger
   *  than this (and within `fileBytes`) travels in a call of its own. */
  callBytes: 32 * 1024 * 1024,
  /** Every file of the site together. */
  runBytes: 500 * 1024 * 1024,
  /** How many files the site may have. */
  runFiles: 5000,
});

const MAX_PATH_LENGTH = 240;
const MAX_PATH_PARTS = 12;
const MAX_PART_LENGTH = 100;

/** The file kinds a site is made of: its pages, styles, scripts, pictures,
 *  fonts, videos and sounds, and a project's own code (an Astro page, a
 *  Next.js page, TypeScript, a config module, its README). Nothing a computer
 *  runs on a double click. */
const SITE_ENDINGS = Object.freeze([
  "html",
  "css",
  "js",
  "json",
  "txt",
  "xml",
  "svg",
  "png",
  "jpg",
  "jpeg",
  "webp",
  "avif",
  "gif",
  "ico",
  "woff",
  "woff2",
  "ttf",
  "otf",
  "mp4",
  "webm",
  "mp3",
  "wav",
  "ogg",
  "m4a",
  "aac",
  "flac",
  "astro",
  "tsx",
  "jsx",
  "ts",
  "mjs",
  "md",
]);
const ENDING_PATTERN = new RegExp(`\\.(?:${SITE_ENDINGS.join("|")})$`);

/**
 * What a full app's own files may be besides (contract 35): the models,
 * textures, shaders, sounds and data a game, a 3D viewer or a tool reads.
 * Only in its own folder, and nothing a computer runs on a double click.
 * Keep packages/editor/src/exporters/site/siteAppPaths.ts in sync.
 */
const APP_ENDINGS = Object.freeze([
  // Models and scenes.
  "glb", "gltf", "bin", "obj", "mtl", "fbx", "stl", "ply", "dae", "3mf", "vox", "vrm", "bvh", "pcd", "drc", "splat", "ksplat", "spz",
  // Pictures the graphics chip reads.
  "ktx", "ktx2", "basis", "dds", "hdr", "exr", "tga", "bmp", "cube", "3dl", "cur",
  // Shaders.
  "glsl", "vert", "frag", "wgsl",
  // Sprites, letters drawn as pictures, levels, moving drawings.
  "atlas", "skel", "fnt", "riv", "lottie", "tmx", "tmj", "ldtk",
  // Sounds and their words.
  "opus", "oga", "weba", "mid", "midi", "sf2", "vtt", "srt",
  // Data and compiled code its own pages load.
  "wasm", "csv", "tsv", "dat", "data", "geojson", "topojson", "yaml", "yml", "onnx", "tflite", "npy", "pb", "webmanifest", "pdf",
]);
const APP_ENDING_PATTERN = new RegExp(`\\.(?:${APP_ENDINGS.join("|")})$`);
/** A finished full app's own folder in a site, named after its build. */
const APP_FOLDER = /^(?:public\/)?_assets\/apps\/[a-f0-9]{16}\//;

/** Whether a site path is one of a full app's own files. */
const isAppFile = (sitePath) => APP_FOLDER.test(sitePath);

// Numbered migration sources only. A database dump, seed, public asset or
// arbitrary SQL file is not a Build source. Normal exports cannot write SQL.
const MIGRATION = /^(?:(?:db|database|supabase)\/)?migrations\/[0-9]{1,20}[_-][A-Za-z0-9][A-Za-z0-9_-]*\.sql$/;

/** The one name that starts with a dot a site may hold, and only as a whole
 *  path: a project's `.gitignore`. Never inside a folder, never a folder. */
const DOT_FILES = new Set([".gitignore"]);

/** A folder part that is a Next.js route group: "(name)", the parentheses
 *  only as its first and last character, the rest a part's own letters. */
const GROUP_PART = /^\([A-Za-z0-9._-]+\)$/;

// Framework route parameters. Brackets elsewhere remain invalid.
const PARAMETER = /^(?:\[(?:\.\.\.)?[A-Za-z_][\w-]*\]|\[\[\.\.\.[A-Za-z_][\w-]*\]\])$/;
const ROUTE_FILE = /\.(?:astro|[jt]sx?)$/;

/** Names Windows keeps for devices, with or without an ending ("CON",
 *  "con.html", "COM1.tar.gz", "CONIN$", "LPT²"). A file or folder of that
 *  name cannot be made there. */
const WINDOWS_NAMES = /^(?:con|prn|aux|nul|conin\$|conout\$|com[1-9¹²³]|lpt[1-9¹²³])(?:\..*)?$/i;

const PART_LETTERS = /^[A-Za-z0-9._-]+$/;
const CONTROL_CHARACTER = /[\u0000-\u001f\u007f]/;

/** The local server's own corner of the address space. No site file may sit
 *  there: the server answers it itself and never looks in the folder. */
const SERVER_CORNER = "_fountible";

/**
 * What is wrong with one part of a site path, or null. The rules of a part
 * alone: its letters, its length, no leading dot, no device name, no dot or
 * space at its end.
 */
function sitePartProblem(part) {
  if (typeof part !== "string" || part === "") return "empty-part";
  if (part[0] === ".") return "dot-part";
  if (!PART_LETTERS.test(part) && !(ROUTE_FILE.test(part) && PARAMETER.test(part.replace(ROUTE_FILE, "")))) return "letters";
  if (part.length > MAX_PART_LENGTH) return "part-too-long";
  if (part.endsWith(".") || part.endsWith(" ")) return "ends-in-dot";
  if (WINDOWS_NAMES.test(part)) return "windows-name";
  return null;
}

/**
 * What is wrong with one part of a site path that is a folder (any part but
 * the last), or null. A part's own rules, plus one more form: a Next.js
 * route group, "(name)", at most 100 characters.
 */
function siteFolderPartProblem(part) {
  if (typeof part === "string" && (GROUP_PART.test(part) || PARAMETER.test(part))) return part.length <= MAX_PART_LENGTH ? null : "part-too-long";
  return sitePartProblem(part);
}

/**
 * What is wrong with a path's parts as names on the disk, or null: the
 * folder parts by the folder rule, the last by a part's own rule, and the one
 * dot file as a whole path. No ending is asked for: a file someone else put
 * in a site's way may have any.
 */
function sitePartsProblem(parts) {
  if (!Array.isArray(parts) || parts.length === 0) return "empty";
  if (parts.length === 1 && DOT_FILES.has(parts[0])) return null;
  for (let index = 0; index < parts.length; index += 1) {
    const problem = index < parts.length - 1 ? siteFolderPartProblem(parts[index]) : sitePartProblem(parts[index]);
    if (problem !== null) return problem;
  }
  return null;
}

/**
 * What is wrong with a site file's path, or null when it may be written.
 *
 * Relative, forward slashes only, at most 12 parts and 240 characters. Every
 * part: `A-Z a-z 0-9 . _ -` only, at most 100 characters, no leading dot (so
 * never `.`, `..` or the app's own `.fountible`), no device name, no dot at
 * its end. A folder part may also be a route group, "(name)". The ending is
 * one of SITE_ENDINGS, in lower case; in a full app's own folder also one of
 * APP_ENDINGS. Project edits and their saved records also accept numbered
 * migrations. The sole dot file is a root .gitignore.
 */
function sitePathProblem(sitePath, { migrations = false } = {}) {
  if (typeof sitePath !== "string") return "not-text";
  if (sitePath === "") return "empty";
  if (sitePath.length > MAX_PATH_LENGTH) return "too-long";
  if (sitePath.includes("\\")) return "backslash";
  if (CONTROL_CHARACTER.test(sitePath)) return "control-character";
  if (sitePath[0] === "/") return "absolute";
  if (DOT_FILES.has(sitePath)) return null;
  const parts = sitePath.split("/");
  if (parts.length > MAX_PATH_PARTS) return "too-deep";
  const problem = sitePartsProblem(parts);
  if (problem !== null) return problem;
  if (parts[0].toLowerCase() === SERVER_CORNER) return "server-corner";
  const last = parts[parts.length - 1];
  if (ENDING_PATTERN.test(last) || (isAppFile(sitePath) && APP_ENDING_PATTERN.test(last)) || (migrations && MIGRATION.test(sitePath))) return null;
  return "ending";
}

/** What a project's own tools make in its folder (npm, Astro, Next.js):
 *  never written by a run, so never on the folder's list, so never replaced,
 *  set aside or deleted by one. Compared without letter case. */
const TOOL_FOLDERS = new Set(["node_modules", "dist"]);
const TOOL_FILES = new Set(["package-lock.json", "next-env.d.ts", "agents.md"]);

/**
 * Why an Astro or Next.js run may not write `sitePath` (already a site path),
 * or null: it names what the project's tools make (`node_modules/`, `dist/`,
 * `package-lock.json`, `next-env.d.ts`, `AGENTS.md`; `.next/` and `.astro/`
 * are dot parts, which no path may have).
 */
function projectPathProblem(sitePath) {
  const parts = pathKey(sitePath).split("/");
  if (parts.length > 1 ? TOOL_FOLDERS.has(parts[0]) : TOOL_FILES.has(parts[0])) return "tools-own";
  return null;
}

/** How two paths are compared: without case, the way the Mac's and Windows'
 *  disks compare names. Two site files may never differ by case alone. */
function pathKey(sitePath) {
  return sitePath.toLowerCase();
}

// ------------------------------------------------------------- addresses

const MAX_ROUTE_LENGTH = 120;
const ROUTE_PART = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/;

/**
 * Whether `route` is a screen's address by the document's own rule
 * (packages/document/src/screenRoutes.ts, isValidRoute): `/` alone, or parts
 * of lowercase letters, digits and dashes each led by a slash, at most 120
 * characters. The only thing `open` ever puts after the local address.
 */
function isScreenRoute(route) {
  if (typeof route !== "string") return false;
  if (route === "/") return true;
  if (route.length > MAX_ROUTE_LENGTH || route[0] !== "/") return false;
  return route
    .slice(1)
    .split("/")
    .every((part) => ROUTE_PART.test(part));
}

const MAX_ADDRESS_LENGTH = 2048;
const MAX_ADDRESS_PARTS = 32;
const MAX_SERVED_PART_LENGTH = 255;
const NEVER_IN_A_SERVED_PART = /[\u0000-\u001f\u007f/\\:]/;

/** One part of an address the server may look for in the folder. Looser than
 *  a site path (a person may add files of their own), but never a hidden
 *  name, a separator, a drive or stream colon, or a device name. */
function servedPartAllowed(part) {
  if (part.length === 0 || part.length > MAX_SERVED_PART_LENGTH) return false;
  if (part[0] === ".") return false;
  if (NEVER_IN_A_SERVED_PART.test(part)) return false;
  if (part.endsWith(".") || part.endsWith(" ")) return false;
  return !WINDOWS_NAMES.test(part);
}

/**
 * The folder parts a request's address names, or null when the server must
 * not look at all. `folder` is true for `/` and for an address that ends in a
 * slash.
 *
 * Each part is decoded on its own, after the split, so an encoded slash or
 * dot (`%2f`, `%2e%2e`) can never become a separator or a way up: a decoded
 * part with a slash, a backslash or a leading dot is refused.
 */
function addressParts(rawUrl) {
  if (typeof rawUrl !== "string" || rawUrl.length > MAX_ADDRESS_LENGTH || rawUrl[0] !== "/") return null;
  let text = rawUrl;
  for (const mark of ["?", "#"]) {
    const at = text.indexOf(mark);
    if (at !== -1) text = text.slice(0, at);
  }
  if (text.includes("\\")) return null;
  const pieces = text.split("/").slice(1);
  const folder = pieces[pieces.length - 1] === "";
  if (folder) pieces.pop();
  if (pieces.length > MAX_ADDRESS_PARTS) return null;
  const parts = [];
  for (const piece of pieces) {
    let part;
    try {
      part = decodeURIComponent(piece);
    } catch {
      return null;
    }
    if (!servedPartAllowed(part)) return null;
    parts.push(part);
  }
  return { parts, folder };
}

/** Whether a request's `Host` names this computer's own loopback: a page
 *  somewhere else that points a name of its own at 127.0.0.1 is refused. */
function hostIsLocal(header) {
  return typeof header === "string" && /^(?:localhost|127\.0\.0\.1)(?::\d{1,5})?$/i.test(header.trim());
}

// ---------------------------------------------------------- content types

const CONTENT_TYPES = Object.freeze({
  ".html": "text/html; charset=utf-8",
  ".htm": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".map": "application/json; charset=utf-8",
  ".webmanifest": "application/manifest+json; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
  ".xml": "application/xml; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".avif": "image/avif",
  ".gif": "image/gif",
  ".ico": "image/x-icon",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
  ".ttf": "font/ttf",
  ".otf": "font/otf",
  ".mp4": "video/mp4",
  ".webm": "video/webm",
  ".mov": "video/quicktime",
  ".mp3": "audio/mpeg",
  ".wav": "audio/wav",
  ".ogg": "audio/ogg",
  ".m4a": "audio/mp4",
  ".aac": "audio/aac",
  ".flac": "audio/flac",
  ".pdf": "application/pdf",
  // A full app's: a browser starts compiled code as it arrives only when it
  // comes as this kind.
  ".wasm": "application/wasm",
  ".glb": "model/gltf-binary",
  ".gltf": "model/gltf+json",
  ".csv": "text/csv; charset=utf-8",
  ".vtt": "text/vtt; charset=utf-8",
  ".opus": "audio/ogg",
  ".oga": "audio/ogg",
  ".weba": "audio/webm",
  // A project's own code, should a pages server ever be asked for it: shown
  // as text, never run.
  ".astro": "text/plain; charset=utf-8",
  ".jsx": "text/plain; charset=utf-8",
  ".tsx": "text/plain; charset=utf-8",
  ".ts": "text/plain; charset=utf-8",
  ".md": "text/markdown; charset=utf-8",
});

/** The content type a file is sent with, by its ending. An ending the table
 *  does not know is sent as plain bytes: the server tells browsers not to
 *  guess. */
function contentTypeFor(fileName) {
  const dot = fileName.lastIndexOf(".");
  const ending = dot === -1 ? "" : fileName.slice(dot).toLowerCase();
  return CONTENT_TYPES[ending] ?? "application/octet-stream";
}

/** Whether a file is sent as a page (and so gets the reload listener). */
function isPage(fileName) {
  return contentTypeFor(fileName).startsWith("text/html");
}

// ------------------------------------------------------- the folder's name

const FALLBACK_FOLDER_NAME = "My site";
const MAX_FOLDER_NAME_LENGTH = 60;
/** How many numbered names are tried ("My site 2" … "My site 200"). */
const MAX_FOLDER_NAME_TRIES = 200;

/** Endings macOS shows as one sealed item instead of a folder. A site's
 *  folder must stay a folder a person can open. */
const PACKAGE_ENDING =
  /\.(app|appex|bundle|component|framework|kext|lproj|mpkg|pkg|playground|plugin|prefpane|qlgenerator|rtfd|saver|scptd|wdgt|workflow|xpc)$/i;

/**
 * A file's name as one folder name that every system accepts.
 *
 * Path separators and the characters Windows refuses become a dash; control
 * characters and invisible formatting characters (which can make a name read
 * as another one) are dropped; a leading dot would hide the folder and a
 * trailing dot or space is dropped by Windows, so both go; a device name
 * gets a suffix. Letters of any language stay. A name with nothing usable
 * left becomes "My site".
 */
function safeFolderName(fileName) {
  let name = typeof fileName === "string" ? fileName.normalize("NFC") : "";
  name = name
    .replace(/\s+/g, " ")
    .replace(/[\p{Cc}\p{Cf}]+/gu, "")
    .replace(/[<>:"/\\|?*]+/g, "-")
    .replace(/ {2,}/g, " ");
  const tidy = (text) => text.replace(/^[\s.-]+/, "").replace(/[\s.-]+$/, "");
  name = tidy(name);
  if (Array.from(name).length > MAX_FOLDER_NAME_LENGTH) {
    name = tidy(Array.from(name).slice(0, MAX_FOLDER_NAME_LENGTH).join(""));
  }
  // Last, so a cut can't leave such an ending behind.
  name = name.replace(PACKAGE_ENDING, "-$1");
  if (name === "") return FALLBACK_FOLDER_NAME;
  if (WINDOWS_NAMES.test(name)) return `${name}-site`;
  return name;
}

/** The nth name tried for a file's folder: "My site", then "My site 2". */
function numberedFolderName(name, n) {
  return n <= 1 ? name : `${name} ${n}`;
}

module.exports = {
  SITES_BASE,
  LOCAL_SITE_KINDS,
  WINDOWS_NAMES,
  PAGE_ENDINGS,
  LIMITS,
  SITE_ENDINGS,
  APP_ENDINGS,
  SERVER_CORNER,
  MAX_PATH_LENGTH,
  MAX_PATH_PARTS,
  MAX_PART_LENGTH,
  MAX_ROUTE_LENGTH,
  MAX_FOLDER_NAME_TRIES,
  FALLBACK_FOLDER_NAME,
  localSiteKinds,
  sitePartProblem,
  siteFolderPartProblem,
  sitePartsProblem,
  sitePathProblem,
  isAppFile,
  projectPathProblem,
  pathKey,
  isScreenRoute,
  addressParts,
  hostIsLocal,
  contentTypeFor,
  isPage,
  safeFolderName,
  numberedFolderName,
};
