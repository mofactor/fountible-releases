// The build of a runnable (contract 35): Bro's folder made into finished
// files that run at any address. The app starts it inside the lock
// (runnableLock.cjs) before every play and at the end. Nothing in the folder
// is asked how to build: no settings file of it is ever read or run.
//
//   node build.mjs <work folder> <where to> <temporary folder> <libraries>

import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const [, , root, out, temp, kit] = process.argv;

/** The color codes of a terminal. */
const plain = (text) => String(text ?? "").replace(/\u001b\[[0-9;]*m/g, "");

/** A folder in a text, however it is written there: with either slash, one or two of them, in any case, or as an address (as in files.mjs). */
const written = (folder) => {
  const literal = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const parts = folder.split(/[\\/]+/).map((part) => `(?:${[...new Set([part, encodeURI(part)])].map(literal).join("|")})`);
  return new RegExp(`(?:file:[\\\\/]*|[\\\\/]+\\?[\\\\/]+)?${parts.join("[\\\\/]+")}(?:[\\\\/]+|(?=$|[\\s'"\`),:;]))`, "gi");
};

/** Every place of this computer a fault could name, and what Bro knows it as. The person's name is in them. */
const PLACES = [
  [root, "", "the folder"], [kit, "node_modules/", "node_modules"], [temp, "$TMPDIR/", "$TMPDIR"], [import.meta.dirname, "", "the app"],
  [/^(?:[A-Za-z]:)?[\\/]Users[\\/][^\\/]+/i.exec(root ?? "")?.[0], "~/", "~"],
].filter(([folder]) => folder).map(([folder, inside, itself]) => [written(folder), inside, itself]);

/** A path of the folder as Bro knows it. */
const local = (text) =>
  PLACES.reduce((said, [place, inside, itself]) => said.replace(place, (found) => (/[\\/]$/.test(found) ? inside : itself)), plain(text))
    .replaceAll(`../${path.basename(root)}/`, "");

/** What went wrong in one or two lines, and the code around it. */
function problem(error) {
  const file = error?.loc?.file ?? error?.id;
  const line = error?.loc?.line;
  const where = typeof file === "string" ? `${local(file.split("?")[0])}${line ? `:${line}` : ""}` : "";
  const text = local(error?.message ?? error).split("\n")[0].slice(0, 500);
  const code = local(error?.frame ?? "").split("\n").map((row) => row.slice(0, 160)).slice(0, 9).join("\n");
  return [where && !text.includes(where) ? `${where}: ${text}` : text, code].filter((part) => part !== "").join("\n");
}

const warnings = [];
let answer;
try {
  const pages = fs
    .readdirSync(root, { withFileTypes: true })
    .filter((entry) => entry.isFile() && /^[\w-][\w.-]*\.html$/.test(entry.name))
    .map((entry) => entry.name);
  if (!pages.includes("index.html")) throw new Error("There is no index.html in the folder: it is the page that opens.");
  const { build } = await import(pathToFileURL(path.join(kit, "vite/dist/node/index.js")).href);
  const note = (message) => {
    const line = local(message).trim().split("\n")[0].slice(0, 300);
    if (line !== "" && warnings.length < 8 && !warnings.includes(line)) warnings.push(line);
  };
  const quiet = () => undefined;
  await build({
    root,
    base: "./",
    configFile: false,
    envFile: false,
    cacheDir: path.join(temp, "vite"),
    clearScreen: false,
    customLogger: { hasWarned: false, info: quiet, warn: note, warnOnce: note, error: quiet, clearScreen: quiet, hasErrorLogged: () => false },
    css: { postcss: {} },
    // A .jsx file needs no import of React's own.
    esbuild: { jsx: "automatic", tsconfigRaw: {}, legalComments: "none" },
    assetsInclude: ["**/*.glb", "**/*.gltf", "**/*.hdr", "**/*.exr", "**/*.ktx2"],
    build: {
      outDir: out,
      emptyOutDir: true,
      modulePreload: false,
      target: "es2022",
      // Told to nobody but the app, which reads faults with it.
      sourcemap: "hidden",
      reportCompressedSize: false,
      chunkSizeWarningLimit: 1e6,
      rollupOptions: { input: Object.fromEntries(pages.map((page) => [page.slice(0, -".html".length), path.join(root, page)])) },
    },
  });
  answer = { ok: true, pages, warnings };
} catch (error) {
  answer = { ok: false, message: problem(error), warnings };
}
// A program of Vite's may still be up: the answer is out before the end.
process.stdout.write(JSON.stringify(answer), () => process.exit(0));
