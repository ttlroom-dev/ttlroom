import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { isBuiltin } from 'node:module';
import { resolve } from 'node:path';
import ts from 'typescript';

const file = relative => resolve(relative);
const cli = file('packages/ttlroom-mcp/dist/cli.mjs');
const read = relative => readFileSync(file(relative));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

function runNode(args, input) {
  const result = spawnSync(process.execPath, args, { input, encoding: 'utf8', timeout: 15_000 });
  if (result.error) throw result.error;
  assert.equal(result.status, 0, result.stderr);
  return result.stdout;
}

const imports = new Set();
const ast = ts.createSourceFile(cli, readFileSync(cli, 'utf8'), ts.ScriptTarget.Latest, true, ts.ScriptKind.JS);
assert.deepEqual(ast.parseDiagnostics, [], 'CLI must parse as JavaScript');

function checkModule(specifier) {
  assert.ok(specifier && ts.isStringLiteral(specifier), 'Dynamic module specifiers are not allowed');
  const name = specifier.text;
  assert.ok(name.startsWith('node:') && isBuiltin(name), 'CLI imports a non-node:* module: ' + name);
  imports.add(name);
}

function visit(node) {
  if (ts.isImportDeclaration(node) || (ts.isExportDeclaration(node) && node.moduleSpecifier)) {
    checkModule(node.moduleSpecifier);
  } else if (ts.isCallExpression(node) && (
    node.expression.kind === ts.SyntaxKind.ImportKeyword ||
    (ts.isIdentifier(node.expression) && ['require', '__require'].includes(node.expression.text))
  )) {
    checkModule(node.arguments[0]);
  }
  ts.forEachChild(node, visit);
}
visit(ast);
assert.ok(imports.has('node:crypto'), 'CLI must contain the Node crypto adapter');
console.log('CLI external module specifiers:', [...imports].sort().join(', '));

const requests = [
  { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26' } },
  { jsonrpc: '2.0', id: 2, method: 'resources/read', params: { uri: 'ttlroom://skill' } },
];
const replies = runNode([cli], requests.map(req => JSON.stringify(req) + '\n').join(''))
  .trim().split('\n').map(line => JSON.parse(line));
const manifest = JSON.parse(read('packages/ttlroom-mcp/package.json'));
assert.deepEqual(manifest.dependencies, {}, 'MCP package must have zero runtime dependencies');
assert.equal(manifest.version, '0.4.0');
assert.deepEqual(manifest.bin, { 'ttlroom-mcp': 'dist/cli.mjs' });
assert.equal(manifest.repository.url, 'git+https://github.com/ttlroom-dev/ttlroom.git');
const serverInfo = replies.find(reply => reply.id === 1)?.result?.serverInfo;
assert.deepEqual(serverInfo, { name: manifest.name, version: manifest.version });
const cliVersion = runNode([cli, '--version']).trim();
assert.equal(cliVersion, manifest.name + ' ' + manifest.version);
console.log('CLI version and MCP initialize agree:', cliVersion);

const resource = replies.find(reply => reply.id === 2)?.result?.contents?.[0];
assert.equal(resource?.uri, 'ttlroom://skill');
const bundleSkill = Buffer.from(resource.text);
const expectedSkillHash = '5f97465e38631a99dfd53f38e1af50a7c51b2cc6917ed254804ba7e01f2c88b0';
for (const [label, bytes] of [
  ['apps/agentrelay-web/public/SKILL.md', read('apps/agentrelay-web/public/SKILL.md')],
  ['apps/agentrelay-web/dist/SKILL.md', read('apps/agentrelay-web/dist/SKILL.md')],
  ['packages/ttlroom-mcp/SKILL.md', read('packages/ttlroom-mcp/SKILL.md')],
  ['packages/ttlroom-mcp/dist/cli.mjs (ttlroom://skill)', bundleSkill],
]) {
  assert.equal(bytes.length, 10926, label);
  assert.equal(sha(bytes), expectedSkillHash, label);
  assert.deepEqual(bytes, bundleSkill, label);
  console.log(label + ': ' + bytes.length + ' bytes; SHA-256 ' + sha(bytes));
}

const vector = 'packages/ttlroom-crypto/vectors/ttlroom-v1.json';
const before = read(vector);
runNode([file('packages/ttlroom-crypto/vectors/generate.mjs')]);
const after = read(vector);
assert.deepEqual(after, before, 'KAT generator did not reproduce the checked-in bytes');
assert.equal(sha(after), '0d365306ff8863c41fd9d44bfaf4419646e8277f87ade96c95d41dd2273f56a0');
console.log(vector + ': deterministic; SHA-256 ' + sha(after));
