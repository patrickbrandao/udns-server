// Says which modules reach the web interface that the binary embeds, for scripts/licenses.
//
// Usage: node scripts/licenses/bundle.mjs <folder of the interface> <output>
//
// It builds the interface again with the configuration of web/vite.config.ts, in memory, and writes a
// JSON file with the modules of every chunk, the files behind every asset, and the SHA-256 of each file
// of the build, which must be the ones of web/dist: the list is then the one of the files that the binary
// has. Paths are relative to the folder of the interface. It takes only Vite, from that folder.
import { createHash } from "node:crypto";
import { existsSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const [folder, output] = process.argv.slice(2);
if (!folder || !output) {
  console.error("usage: node scripts/licenses/bundle.mjs <folder of the interface> <output>");
  process.exit(2);
}
const web = realpathSync(folder);
const target = path.resolve(output);
process.chdir(web);

const { build } = await import(
  pathToFileURL(path.join(web, "node_modules/vite/dist/node/index.js")).href
);

/** The name of a module from the folder of the interface; virtual ones, which start with NUL, stay as they are. */
const relative = (id) => (path.isAbsolute(id) ? path.relative(web, id) : id).split(path.sep).join("/");

const modules = new Set();

/** Adds the style sheets that another one imports, which the build does not name as modules. */
const addImports = (file) => {
  for (const [, name] of readFileSync(file, "utf8").matchAll(/@import\s+(?:url\(\s*)?["']?([^"')\s;]+)/g)) {
    if (/^([a-z]+:)?\/\//i.test(name)) continue;
    const found = [path.resolve(path.dirname(file), name), path.join(web, "node_modules", name)]
      .flatMap((base) => [base, `${base}.css`, path.join(base, "package.json")])
      .find((candidate) => path.extname(candidate) !== "" && existsSync(candidate));
    if (!found) throw new Error(`${relative(file)} imports ${name}, which was not found`);
    if (modules.has(relative(found))) continue;
    modules.add(relative(found));
    if (found.endsWith(".css")) addImports(found);
  }
};
const collect = {
  name: "udns-licenses",
  generateBundle(_options, bundle) {
    for (const item of Object.values(bundle)) {
      if (item.type === "chunk") {
        for (const id of Object.keys(item.modules)) modules.add(relative(id));
      } else {
        for (const id of item.originalFileNames ?? []) modules.add(relative(id));
      }
    }
  },
};

const result = await build({
  root: web,
  configFile: path.join(web, "vite.config.ts"),
  logLevel: "error",
  plugins: [collect],
  build: { write: false },
});

const files = {};
for (const { output: items } of [result].flat()) {
  for (const item of items) {
    const content = item.type === "chunk" ? item.code : item.source;
    files[item.fileName] = createHash("sha256").update(content).digest("hex");
  }
}
for (const id of [...modules]) {
  if (/\.css$/.test(id)) addImports(path.join(web, id));
}
writeFileSync(target, `${JSON.stringify({ files, modules: [...modules].sort() }, null, 2)}\n`);
