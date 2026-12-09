import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { loadConfig } from "../dist/config.js";
import { PathGuard, WorkspaceManager } from "../dist/guard.js";
import { editTextFile, writeTextFile } from "../dist/fsOps.js";
import { createCodexProServer } from "../dist/server.js";
import { findIntroducedSecretValue, hasSecretValue, introducesSecretValue, redactSensitiveText } from "../dist/redact.js";

const root = await fs.mkdtemp(path.join(os.tmpdir(), "codexpro-secret-diff-"));
try {
  const config = loadConfig(["--root", root, "--allow-root", root, "--bash", "off"]);
  assert.equal(config.secretWriteGuard, true);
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
  assert.deepEqual(findIntroducedSecretValue(seed + "\n", seed + "\nservice_token=" + "p".repeat(28) + "\n"), {
    line: 2,
    rule: "secret_assignment",
  });

  // Real object-field credential literals still trigger diff checks when duplicated or modified.
  const existingField = 'leaseToken: "' + "a1b2c3d4e5f6g7h8i9j0" + '"';
  assert.equal(hasSecretValue(existingField), true);
  assert.equal(introducesSecretValue(existingField + "\nstate=old", existingField + "\nstate=new"), false);
  assert.equal(introducesSecretValue(existingField + "\n", existingField + "\n" + existingField + "\n"), true);

  // Non-credential TypeScript code patterns must not false-positive or be redacted.
  const benignSourceSamples = [
    'tokenizer: "o200k_base_encoding",',
    'tokenizer: "gpt-4o-tokenizer",',
    "tokenizer: TokenizerImplementation;",
    "tokenizer: createApproxTokenizer,",
    'tokenizerName: "tiktoken-o200k",',
    "tokenBudget: ModelTokenBudgetConfig;",
    "maxOutputTokens: DEFAULT_MAX_OUTPUT_TOKENS,",
    'const defaultTokenizer = "char_ratio_estimator";',
    "tokenBudget: options.maxContextTokens,",
    'tokenTrimStrategy: "drop_oldest_non_system",',
    "const remainingTokens = budget.availableTokens;",
    "tokenBudget: ContextTokenBudgetPolicy;",
    "systemTokens: estimateSystemPromptTokens,",
    "accessToken: identity.sessionAccessToken,",
    "leaseToken: params.credentialReferencecredentialReference,",
    'tokenScope: "workspace:agent:memory",',
    'secretPolicy: "never_store_raw_secrets",',
    "const memoryTokenBudget = config.memoryTokenBudget;",
    "privateKey: CryptoPrivateKeyMaterial;",
    'password: "Password must be at least 8 characters",',
    'secret: "从环境变量读取密钥，不要硬编码",',
    'api_key: "${OPENAI_API_KEY}",',
    'token: "${{ secrets.GITHUB_TOKEN }}",',
    'privateKeyPath: "/home/user/.ssh/id_ed25519",',
    "const url = 'https://example.com/mcp?token=${MY_TOKEN}';",
  ];
  for (const sample of benignSourceSamples) {
    assert.equal(hasSecretValue(sample), false, `expected benign sample not to trigger secret guard: ${sample}`);
    assert.equal(redactSensitiveText(sample), sample, `expected benign sample not to be redacted: ${sample}`);
  }

  // Real secrets inside otherwise benign lines must still be caught and redacted.
  assert.equal(hasSecretValue('const tokenBudget = "sk-realSecretValue123";'), true);
  assert.equal(hasSecretValue('privateKey: "-----BEGIN RSA PRIVATE KEY-----"'), true);
  assert.equal(
    hasSecretValue("token: eyJhbGciOiJIUzI1NiJ9.eyJ0dW5uZWwiOiJjb2RleHBybyJ9.signature1234567890"),
    true,
  );

  // Writing clean TypeScript domain files (model-specs, context, memory) succeeds even with secretWriteGuard enabled.
  await writeTextFile(config, guard, workspace, "model-specs.ts", benignSourceSamples.join("\n") + "\n");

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
    /Secret-looking content is blocked from edit \(line 2, rule: secret_assignment\)/,
  );
  assert.equal(await fs.readFile(first, "utf8"), safeContent, "rejected edit must not mutate the file");
  await assert.rejects(
    writeTextFile(config, guard, workspace, "existing.ts", safeContent + seed + "\n"),
    /Secret-looking content is blocked from write \(line 4, rule: secret_assignment\)/,
  );
  await assert.rejects(
    writeTextFile(config, guard, workspace, "new.ts", seed + "\n"),
    /Secret-looking content is blocked from write \(line 1, rule: secret_assignment\)/,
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

  // Disabling the write guard via env or CLI flag allows write and edit without blocking.
  const prevGuardEnv = process.env.CODEXPRO_SECRET_WRITE_GUARD;
  try {
    process.env.CODEXPRO_SECRET_WRITE_GUARD = "0";
    const envDisabledConfig = loadConfig(["--root", root, "--allow-root", root, "--bash", "off"]);
    assert.equal(envDisabledConfig.secretWriteGuard, false);
    const cliDisabledConfig = loadConfig(["--root", root, "--allow-root", root, "--bash", "off", "--no-secret-write-guard"]);
    assert.equal(cliDisabledConfig.secretWriteGuard, false);
    const cliReEnabledConfig = loadConfig(["--root", root, "--allow-root", root, "--bash", "off", "--secret-write-guard=1"]);
    assert.equal(cliReEnabledConfig.secretWriteGuard, true);

    await writeTextFile(envDisabledConfig, guard, workspace, "unguarded.ts", seed + "\n");
    assert.equal(await fs.readFile(path.join(root, "unguarded.ts"), "utf8"), seed + "\n");
    await editTextFile(envDisabledConfig, guard, workspace, "unguarded.ts", seed, "service_token=" + "p".repeat(28));
    assert.equal(await fs.readFile(path.join(root, "unguarded.ts"), "utf8"), "service_token=" + "p".repeat(28) + "\n");

    // Verify server instantiates cleanly with secretWriteGuard disabled.
    const server = createCodexProServer(envDisabledConfig);
    assert.ok(server);
  } finally {
    if (prevGuardEnv === undefined) delete process.env.CODEXPRO_SECRET_WRITE_GUARD;
    else process.env.CODEXPRO_SECRET_WRITE_GUARD = prevGuardEnv;
  }

  console.log("Secret-diff write/edit smoke: PASS");
} finally {
  await fs.rm(root, { recursive: true, force: true });
}
