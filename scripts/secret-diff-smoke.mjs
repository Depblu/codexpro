import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { loadConfig } from "../dist/config.js";
import { PathGuard, WorkspaceManager } from "../dist/guard.js";
import { editTextFile, writeTextFile } from "../dist/fsOps.js";
import { hasSecretValue, introducesSecretValue } from "../dist/redact.js";

const root = await fs.mkdtemp(path.join(os.tmpdir(), "codexpro-secret-diff-"));
try {
  const config = loadConfig(["--root", root, "--allow-root", root, "--bash", "off"]);
  const workspace = new WorkspaceManager(config).openWorkspace(root);
  const guard = new PathGuard(config);
  const seed = "service_token=" + "q".repeat(28);
  const first = path.join(root, "existing.ts");
  await fs.writeFile(first, seed + "\nstate=old\n", "utf8");

  assert.equal(hasSecretValue(seed), true);
  assert.equal(introducesSecretValue(seed + "\n", seed + "\nstate=ok\n"), false);
  assert.equal(introducesSecretValue(seed + "\n", seed + "\n" + seed + "\n"), true);
  assert.equal(introducesSecretValue(seed + "\n", "service_token=" + "p".repeat(28) + "\n"), true);
  assert.equal(introducesSecretValue(seed + "\n", "state=removed\n"), false);
  assert.equal(introducesSecretValue("", seed + "\n"), true);
  // TypeScript object fields can look like tokens even when the value is an identifier.
  const existingField = "leaseToken: " + "params." + "credentialReference".repeat(2);
  assert.equal(hasSecretValue(existingField), true);
  assert.equal(introducesSecretValue(existingField + "\nstate=old", existingField + "\nstate=new"), false);
  assert.equal(introducesSecretValue(existingField + "\n", existingField + "\n" + existingField + "\n"), true);

  const multilineYaml = "tokens:\n  frontier_input_uncached:\n  frontier_output:\n";
  assert.equal(hasSecretValue(multilineYaml), false);
  assert.equal(introducesSecretValue("", multilineYaml), false);
  assert.equal(introducesSecretValue(seed + " // a\n", seed + " // b\n"), true);
  assert.equal(introducesSecretValue(seed + "\r\nstate=old\r\n", seed + "\nstate=new\n"), false);

  await editTextFile(config, guard, workspace, "existing.ts", "state=old", "state=new");
  const changed = await fs.readFile(first, "utf8");
  assert.equal(changed, seed + "\nstate=new\n");
  await writeTextFile(config, guard, workspace, "existing.ts", changed + "safe=1\n");
  const safeContent = await fs.readFile(first, "utf8");
  assert.equal(safeContent, seed + "\nstate=new\nsafe=1\n");

  await assert.rejects(
    editTextFile(config, guard, workspace, "existing.ts", "state=new", "service_token=" + "p".repeat(28)),
    /Secret-looking content is blocked/,
  );
  assert.equal(await fs.readFile(first, "utf8"), safeContent, "rejected edit must not mutate the file");
  await assert.rejects(
    writeTextFile(config, guard, workspace, "existing.ts", safeContent + seed + "\n"),
    /Secret-looking content is blocked/,
  );
  await assert.rejects(
    writeTextFile(config, guard, workspace, "new.ts", seed + "\n"),
    /Secret-looking content is blocked/,
  );
  await assert.rejects(fs.access(path.join(root, "new.ts")));
  await assert.rejects(
    writeTextFile(config, guard, workspace, "nested/new.ts", seed + "\n", { createDirs: true }),
    /Secret-looking content is blocked/,
  );
  await assert.rejects(fs.access(path.join(root, "nested")));
  assert.equal(await fs.readFile(first, "utf8"), safeContent);

  // Removing the original secret is permitted.
  await editTextFile(config, guard, workspace, "existing.ts", seed + "\n", "");
  assert.equal(await fs.readFile(first, "utf8"), "state=new\nsafe=1\n");
  console.log("Secret-diff write/edit smoke: PASS");
} finally {
  await fs.rm(root, { recursive: true, force: true });
}
