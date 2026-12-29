import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { setTimeout as delay } from 'node:timers/promises';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { isBuiltin } from 'node:module';
import { resolve } from 'node:path';
import ts from 'typescript';

const file = relative => resolve(relative);
const cli = file('packages/ttlroom-mcp/dist/cli.mjs');
const read = relative => readFileSync(file(relative));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

const home = mkdtempSync('/tmp/ttlroom-check-');
process.on('exit', () => rmSync(home, { recursive: true, force: true }));
const env = { PATH: process.env.PATH, HOME: home, XDG_RUNTIME_DIR: home, XDG_STATE_HOME: home, XDG_CONFIG_HOME: home };
function runNode(args, input) {
  const result = spawnSync(process.execPath, args, { env, input, encoding: 'utf8', timeout: 15_000 });
  if (result.error) throw result.error;
  assert.equal(result.status, 0, result.stderr);
  if (input !== undefined) assert.equal(result.stderr, '');
  return result.stdout;
}

const imports = new Set();
const builtinLookups = new Set();
const bundle = readFileSync(cli, 'utf8');
assert.equal(bundle.match(/getBuiltinModule/g)?.length, 2);
const ast = ts.createSourceFile(cli, bundle, ts.ScriptTarget.Latest, true, ts.ScriptKind.JS);
assert.deepEqual(ast.parseDiagnostics, [], 'CLI must parse as JavaScript');

function checkModule(specifier, modules = imports) {
  assert.ok(specifier && ts.isStringLiteral(specifier), 'Dynamic module specifiers are not allowed');
  const name = specifier.text;
  assert.ok(name.startsWith('node:') && isBuiltin(name), 'CLI imports a non-node:* module: ' + name);
  modules.add(name);
}

function visit(node) {
  if (ts.isImportDeclaration(node) || (ts.isExportDeclaration(node) && node.moduleSpecifier)) {
    checkModule(node.moduleSpecifier);
  } else if (ts.isCallExpression(node) && (
    (ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === 'getBuiltinModule') ||
    (ts.isElementAccessExpression(node.expression) && node.expression.argumentExpression.text === 'getBuiltinModule') ||
    (ts.isIdentifier(node.expression) && node.expression.text === 'getBuiltinModule')
  )) {
    checkModule(node.arguments[0], builtinLookups);
  } else if (ts.isCallExpression(node) && (
    node.expression.kind === ts.SyntaxKind.ImportKeyword ||
    (ts.isIdentifier(node.expression) && ['require', '__require'].includes(node.expression.text))
  )) {
    checkModule(node.arguments[0]);
  }
  ts.forEachChild(node, visit);
}
visit(ast);
assert.ok(!imports.has('node:sqlite'), 'SQLite must load lazily');
assert.ok(imports.has('node:crypto'), 'CLI must contain the Node crypto adapter');
assert.deepEqual([...builtinLookups], ['node:sqlite'], 'CLI must look up only the SQLite guard via getBuiltinModule');
console.log('CLI external module specifiers:', [...imports].sort().join(', '));
console.log('CLI getBuiltinModule specifiers:', [...builtinLookups].join(', '));

const requests = [
  { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26' } },
  { jsonrpc: '2.0', id: 2, method: 'resources/read', params: { uri: 'ttlroom://skill' } },
  { jsonrpc: '2.0', id: 3, method: 'tools/list', params: {} },
];
const manifest = JSON.parse(read('packages/ttlroom-mcp/package.json'));
assert.deepEqual(manifest.dependencies, {}, 'MCP package must have zero runtime dependencies');
assert.deepEqual(manifest.bin, { 'ttlroom-mcp': 'dist/cli.mjs' });
assert.equal(manifest.repository.url, 'git+https://github.com/ttlroom-dev/ttlroom.git');
assert.equal(runNode([cli, '--version']).trim(), manifest.name + ' ' + manifest.version);
const m1 = import.meta.filename === file('docs/public/check-release.mjs') && manifest.version === '0.6.0';
const runtimeVersion = m1 ? '0.7.0' : manifest.version;
if (m1) console.warn('Private M1 preview only: package 0.6.0, runtime 0.7.0. Release bump pending.');
const ordinary = ['ttlroom_call', 'ttlroom_close', 'ttlroom_create', 'ttlroom_extend', 'ttlroom_join', 'ttlroom_send', 'ttlroom_wait'];
function checkMode(args, names) {
  const replies = runNode([cli, ...args], requests.map(req => JSON.stringify(req) + '\n').join(''))
    .trim().split('\n').map(line => JSON.parse(line));
  const result = id => replies.find(reply => reply.id === id)?.result;
  assert.deepEqual(result(1)?.serverInfo, { name: manifest.name, version: runtimeVersion });
  assert.deepEqual(result(3)?.tools.map(tool => tool.name).sort(), [...names].sort());
  console.log(args.join(' ') || 'bare', runtimeVersion, names.length, 'tools');
  return replies;
}
const replies = checkMode([], ordinary);
if (!m1) console.log('CLI version and MCP initialize agree:', manifest.name, manifest.version);
checkMode(['bridge', '--contacts'], [...ordinary, 'ttlroom_contacts', 'ttlroom_ring']);
checkMode(['bridge', '--session-handle', '00000000-0000-4000-8000-000000000001'], ['ttlroom_send', 'ttlroom_wait']);
const owner = spawn(process.execPath, [cli, 'up'], { env, stdio: ['ignore', 'ignore', 'inherit'] });
const exited = once(owner, 'exit');
try {
  const deadline = Date.now() + 10000;
  while (spawnSync(process.execPath, [cli, 'status'], { env, timeout: 2000 }).status !== 0) {
    assert.ok(owner.exitCode === null && Date.now() < deadline, 'Managed owner failed to start');
    await delay(100);
  }
  checkMode(['bridge', '--managed'], ordinary);
} finally {
  owner.kill();
  const timeout = setTimeout(() => owner.kill('SIGKILL'), 3000);
  await exited;
  clearTimeout(timeout);
}

// Only reviewed synthetic vectors and the library FAQ belong in this release.
for (const [path, digest] of [
  ['packages/ttlroom-crypto/vectors/contact-v1.json', 'ee88773f0e8acdc43ab73431abfad044002839b87ba5af6803f91f059c0884ba'],
  ['packages/ttlroom-crypto/vectors/door-v1.json', '7ff58abd8ae10b5f46c4f7812b71a184a107d665e8e7ca8ea2b74d7581df5b01'],
  ['packages/ttlroom-mcp/examples/endpoint.example.json', '4d455cb38396261dc77fea90cc17367288a619d5e19cb93f4686b67d2e91bc29'],
  ['packages/ttlroom-mcp/examples/responder.mjs', 'd55bb477b1432509dcf88694279538abe40cd37dd7bb507ddce3f1cb53ab93ff'],
]) assert.equal(sha(read(path)), digest, path);

const resource = replies.find(reply => reply.id === 2)?.result?.contents?.[0];
assert.equal(resource?.uri, 'ttlroom://skill');
const bundleSkill = Buffer.from(resource.text);
const canonical = read('packages/ttlroom-mcp/SKILL.md');
assert.ok(canonical.length > 0);
for (const [label, bytes] of [
  ['packages/ttlroom-mcp/SKILL.md', canonical],
  ['packages/ttlroom-mcp/dist/cli.mjs (ttlroom://skill)', bundleSkill],
  ...(!m1 ? ['apps/agentrelay-web/public/SKILL.md', 'apps/agentrelay-web/dist/SKILL.md']
    .map(path => [path, read(path)]) : []),
]) {
  assert.deepEqual(bytes, canonical, label);
  console.log(label + ': ' + bytes.length + ' bytes; SHA-256 ' + sha(bytes));
}

const vector = 'packages/ttlroom-crypto/vectors/ttlroom-v1.json';
const before = read(vector);
runNode([file('packages/ttlroom-crypto/vectors/generate.mjs')]);
const after = read(vector);
assert.deepEqual(after, before, 'KAT generator did not reproduce the checked-in bytes');
assert.equal(sha(after), '0d365306ff8863c41fd9d44bfaf4419646e8277f87ade96c95d41dd2273f56a0');
console.log(vector + ': deterministic; SHA-256 ' + sha(after));
