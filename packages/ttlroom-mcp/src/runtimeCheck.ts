import crypto from 'node:crypto';
import { createRequire } from 'node:module';

export function checkRuntime(version = process.versions.node, needsSqlite = false) {
  const match = /^(\d+)\.(\d+)\.(\d+)$/.exec(version);
  if (!match || +match[1]! < 24 || (+match[1]! === 24 && +match[2]! < 7)) return 'NODE_TOO_OLD';
  try {
    const pair = crypto.generateKeyPairSync('ml-kem-768');
    const { ciphertext, sharedKey } = crypto.encapsulate(pair.publicKey);
    if (!crypto.decapsulate(pair.privateKey, ciphertext).equals(sharedKey)) return 'ML_KEM_UNAVAILABLE';
  } catch {
    return 'ML_KEM_UNAVAILABLE';
  }
  if (needsSqlite) {
    try {
      if (typeof createRequire(import.meta.url)('node:sqlite').DatabaseSync !== 'function') return 'SQLITE_UNAVAILABLE';
    } catch {
      return 'SQLITE_UNAVAILABLE';
    }
  }
  return undefined;
}

// Keep the entry bundle targeted at node18 so unsupported runtimes can print this diagnostic.
export async function launch(args: string[], run: () => Promise<void>) {
  if (['--help', '-h', '--version', '-v'].includes(args[0] ?? '') ||
      (args[0] === 'install-skill' && args.some(a => a === '--help' || a === '-h'))) {
    const { dispatchCliArgs } = await import('./installSkill.js');
    process.exitCode = dispatchCliArgs(args, { stdout: console.log, stderr: console.error }) ?? 0;
    return;
  }
  const error = checkRuntime(process.versions.node, args[0] === 'public-host' &&
    !['--help', 'wizard', 'import-md', 'apply-facts'].includes(args[1] ?? ''));
  if (error) {
    console.error(error + ' — Node 24.7.0+ with native ML-KEM and host SQLite required. Run: nvm install 24');
    process.exitCode = 1;
    return;
  }
  await run();
}
