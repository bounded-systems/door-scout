/**
 * The image recipe in flake.nix copies scoutd's files one by one, so a new
 * import can be missed, and then the image cannot start. This walks the imports
 * from scoutd.ts and checks that the recipe copies each file to its place.
 */
import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { dirname, join, normalize } from "node:path";

const root = join(import.meta.dir, "..");

/** Every file in this repository that `entry` loads, itself included. */
function loadedFiles(entry: string, seen = new Set<string>()): Set<string> {
  if (seen.has(entry)) return seen;
  seen.add(entry);
  if (entry.endsWith(".json")) return seen;
  const source = readFileSync(join(root, entry), "utf-8");
  for (const { path } of new Bun.Transpiler({ loader: "ts" }).scanImports(source)) {
    if (!path.startsWith(".")) continue;
    const file = normalize(join(dirname(entry), path));
    loadedFiles(/\.\w+$/.test(file) ? file : `${file}.ts`, seen);
  }
  return seen;
}

test("the image contains every file scoutd loads", () => {
  const recipe = readFileSync(join(root, "flake.nix"), "utf-8");
  const files = [...loadedFiles("scoutd.ts")];
  expect(files).toContain("package.json");
  expect(files).toContain("guest-room/mod.ts");
  const missing = files.filter((f) => !recipe.includes(`cp \${./${f}} $out/app/${f}\n`));
  expect(missing).toEqual([]);
});
