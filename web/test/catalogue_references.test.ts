// User-facing messages keep specification references in the help disclosure.
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";
import { eq, test } from "./support/harness.js";
import { WEB_DIR } from "./support/paths.js";

test("r_nf_04_catalogue_sentences_have_no_specification_identifiers", () => {
  const problems: string[] = [];
  const reference = /\bM\d+\b|\b(?:P|H|R(?:-[A-Z]+)?|I|F|TH|SA|B|ADR|SoD|L|O)-\d{2,3}\b/;
  eq(reference.test("Arrives in M5"), true, "release milestones are internal");
  function scan(dir: string): void {
    for (const name of readdirSync(dir)) {
      const path = join(dir, name);
      if (statSync(path).isDirectory()) { scan(path); continue; }
      if (!name.endsWith(".en.ts")) continue;
      const source = ts.createSourceFile(path, readFileSync(path, "utf8"), ts.ScriptTarget.Latest, true);
      function visit(node: ts.Node): void {
        if (ts.isPropertyAssignment(node) && ts.isStringLiteralLike(node.initializer) && reference.test(node.initializer.text)) {
          problems.push(path + " " + node.name.getText(source));
        }
        ts.forEachChild(node, visit);
      }
      visit(source);
    }
  }
  scan(join(WEB_DIR, "src"));
  eq(problems, [], "specification identifiers in visible catalogue text");
});
