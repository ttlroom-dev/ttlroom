import { dispatchCliArgs } from './installSkill.js';
import { TTLRoomMcpServer } from './mcp.js';
import { attachStdioTransport } from './stdio.js';

function startStdioServer(): void {
  const server = new TTLRoomMcpServer();
  const transport = attachStdioTransport(server);

  const cleanup = () => {
    transport.shutdown();
  };

  process.once('SIGINT', () => {
    cleanup();
    process.exit(0);
  });
  process.once('SIGTERM', () => {
    cleanup();
    process.exit(0);
  });
  process.once('exit', cleanup);
}

function main(): void {
  const exitCode = dispatchCliArgs(process.argv.slice(2), {
    stdout: (line) => {
      process.stdout.write(`${line}\n`);
    },
    stderr: (line) => {
      process.stderr.write(`${line}\n`);
    },
  });

  if (exitCode !== null) {
    process.exit(exitCode);
  }

  startStdioServer();
}

main();
