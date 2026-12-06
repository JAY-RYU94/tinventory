import { build } from "esbuild";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";

const path = (relative) => fileURLToPath(new URL(relative, import.meta.url));
const check = process.argv.includes("--check");
const result = await build({
  entryPoints: [path("./src/main.jsx")],
  outfile: path("../src/swinventory/server/web/frontend.js"),
  bundle: true,
  format: "esm",
  jsx: "automatic",
  minify: true,
  legalComments: "linked",
  write: !check,
  define: { "process.env.NODE_ENV": '"production"' },
});
if (check) {
  for (const file of result.outputFiles) {
    const bundled = await readFile(file.path).catch(() => null);
    if (!bundled || !bundled.equals(file.contents)) {
      throw new Error(`Bundle is out of date: ${file.path}. Run npm run build.`);
    }
  }
}
