// Offline build with esbuild (for machines that cannot download Vite). Same output layout as `vite build`.
//   node tools/offline-build.mjs            (looks for esbuild/react in ./node_modules, then extra paths)
//   NODE_PATHS=/opt/npm-tools/node_modules node tools/offline-build.mjs
import { execSync } from "node:child_process";
import { copyFileSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { delimiter, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const extra = (process.env.NODE_PATHS ?? "").split(delimiter).filter(Boolean);
let globalRoot = "";
try { globalRoot = execSync("npm root -g").toString().trim(); } catch { /* no npm */ }
const paths = [join(root, "node_modules"), ...extra, globalRoot].filter(Boolean);

function load(name) {
  for (const p of paths) {
    try { return createRequire(join(p, "_.js"))(name); } catch { /* next */ }
  }
  throw new Error(`cannot find ${name} in ${paths.join(", ")}`);
}
const esbuild = load("esbuild");

const dist = join(root, "dist");
rmSync(dist, { recursive: true, force: true });
const result = await esbuild.build({
  entryPoints: { app: join(root, "src/main.tsx") },
  bundle: true,
  outdir: join(dist, "assets"),
  format: "esm",
  jsx: "automatic",
  target: "es2022",
  minify: true,
  sourcemap: true,
  metafile: true,
  nodePaths: paths,
  define: { "process.env.NODE_ENV": '"production"' },
  logLevel: "warning",
});
const html = readFileSync(join(root, "index.html"), "utf8")
  .replace('<script type="module" src="/src/main.tsx"></script>', '<script type="module" src="/assets/app.js"></script>')
  .replace("</head>", '  <link rel="stylesheet" href="/assets/app.css" />\n  </head>');
writeFileSync(join(dist, "index.html"), html);
mkdirSync(dist, { recursive: true });
for (const f of readdirSync(join(root, "public"))) copyFileSync(join(root, "public", f), join(dist, f));
const out = Object.entries(result.metafile.outputs).filter(([f]) => !f.endsWith(".map"));
for (const [f, o] of out) console.log(`${f.replace(root + "/", "")}  ${(o.bytes / 1024).toFixed(0)} KB`);
