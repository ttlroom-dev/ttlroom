import type { Readable, Writable } from 'node:stream';
import {
  DEFAULT_MAX_FRAME_BYTES,
  isValidJsonRpcRequestId,
  type TTLRoomMcpServer,
} from './mcp.js';

export const DEFAULT_MAX_IN_FLIGHT = 16;
export const DEFAULT_MAX_PENDING_WRITES = 64;
export const DEFAULT_MAX_PENDING_WRITE_BYTES = 4 * 1024 * 1024; // 4 MiB

export const STDIO_DIAGNOSTIC_DISPATCH_ERROR = 'STDIO_DISPATCH_ERROR';
export const STDIO_DIAGNOSTIC_WRITE_QUEUE_FULL = 'STDIO_WRITE_QUEUE_FULL';

export interface StdioTransportOptions {
  input?: Readable;
  output?: Writable;
  stderrWriter?: (line: string) => void;
  maxFrameBytes?: number;
  maxInFlight?: number;
  maxPendingWrites?: number;
  maxPendingWriteBytes?: number;
  onClose?: () => void;
}

export interface StdioTransportStats {
  inFlight: number;
  pendingWrites: number;
  pendingWriteBytes: number;
  waitingForDrain: boolean;
  inputPaused: boolean;
}

export interface StdioTransportHandle {
  readonly closed: Promise<void>;
  shutdown: () => void;
  getStats: () => StdioTransportStats;
}

function extractSafeBusyErrorId(rawLine: string): string | number | null {
  try {
    const parsed = JSON.parse(rawLine) as unknown;
    if (
      parsed &&
      typeof parsed === 'object' &&
      !Array.isArray(parsed) &&
      Object.prototype.hasOwnProperty.call(parsed, 'id')
    ) {
      const candidate = (parsed as { id?: unknown }).id;
      if (isValidJsonRpcRequestId(candidate)) {
        return candidate;
      }
    }
  } catch {
    // Ignore parse failures when rejecting due to server busy.
  }
  return null;
}

/**
 * Attaches a bounded newline-delimited JSON-RPC 2.0 stdio transport:
 * - Enforces a strict incoming frame byte cap (discarding oversized remainders without buffering).
 * - Bounds concurrent in-flight requests and rejects excess immediately with JSON-RPC -32000.
 * - Respects stdout write backpressure with a drain listener, stdin pause/resume, and bounded pending write queue.
 */
export function attachStdioTransport(
  server: TTLRoomMcpServer,
  options: StdioTransportOptions = {},
): StdioTransportHandle {
  const input = options.input ?? process.stdin;
  const output = options.output ?? process.stdout;
  const stderrWriter =
    options.stderrWriter ??
    ((line: string) => {
      process.stderr.write(`${line}\n`);
    });
  const maxFrameBytes =
    typeof options.maxFrameBytes === 'number' &&
    Number.isFinite(options.maxFrameBytes) &&
    options.maxFrameBytes > 0
      ? Math.floor(options.maxFrameBytes)
      : DEFAULT_MAX_FRAME_BYTES;
  const maxInFlight =
    typeof options.maxInFlight === 'number' &&
    Number.isFinite(options.maxInFlight) &&
    options.maxInFlight > 0
      ? Math.floor(options.maxInFlight)
      : DEFAULT_MAX_IN_FLIGHT;
  const maxPendingWrites =
    typeof options.maxPendingWrites === 'number' &&
    Number.isFinite(options.maxPendingWrites) &&
    options.maxPendingWrites > 0
      ? Math.floor(options.maxPendingWrites)
      : DEFAULT_MAX_PENDING_WRITES;
  const maxPendingWriteBytes =
    typeof options.maxPendingWriteBytes === 'number' &&
    Number.isFinite(options.maxPendingWriteBytes) &&
    options.maxPendingWriteBytes > 0
      ? Math.floor(options.maxPendingWriteBytes)
      : DEFAULT_MAX_PENDING_WRITE_BYTES;

  const utf8Decoder = new TextDecoder('utf-8', { fatal: true });

  let chunks: Buffer[] = [];
  let bufferedBytes = 0;
  let discardingOversized = false;

  const inFlight = new Set<Promise<void>>();
  const writeQueue: Array<{ frame: string; bytes: number }> = [];
  let writeQueueBytes = 0;
  let waitingForDrain = false;
  let inputPaused = false;
  let stdinClosed = false;
  let outputClosed = false;
  let finished = false;

  let resolveClosed!: () => void;
  const closed = new Promise<void>((resolve) => {
    resolveClosed = resolve;
  });

  const pauseInput = () => {
    if (!inputPaused && !stdinClosed) {
      input.pause();
      inputPaused = true;
    }
  };

  const resumeInputIfReady = () => {
    if (inputPaused && !stdinClosed && !waitingForDrain && writeQueue.length === 0) {
      input.resume();
      inputPaused = false;
    }
  };

  const finish = () => {
    if (finished) {
      return;
    }
    finished = true;
    input.off('data', onData);
    input.off('end', onEnd);
    input.off('close', onEnd);
    input.off('error', onInputError);
    output.off('drain', onDrain);
    output.off('close', onOutputClosed);
    output.off('error', onOutputClosed);

    chunks = [];
    bufferedBytes = 0;
    discardingOversized = false;
    writeQueue.length = 0;
    writeQueueBytes = 0;
    waitingForDrain = false;

    server.shutdown();
    options.onClose?.();
    resolveClosed();
  };

  const maybeFinish = () => {
    if (finished) {
      return;
    }
    if (
      stdinClosed &&
      inFlight.size === 0 &&
      (outputClosed || (!waitingForDrain && writeQueue.length === 0))
    ) {
      finish();
    }
  };

  const enqueueWrite = (responseLine: string) => {
    if (outputClosed || finished) {
      return;
    }

    const frame = `${responseLine}\n`;
    const bytes = Buffer.byteLength(frame, 'utf8');

    if (!waitingForDrain && writeQueue.length === 0) {
      let ok = false;
      try {
        ok = output.write(frame);
      } catch {
        onOutputClosed();
        return;
      }
      if (!ok) {
        waitingForDrain = true;
        pauseInput();
      }
      return;
    }

    if (
      writeQueue.length >= maxPendingWrites ||
      writeQueueBytes + bytes > maxPendingWriteBytes
    ) {
      pauseInput();
      stderrWriter(`[ttlroom-mcp] diag=${STDIO_DIAGNOSTIC_WRITE_QUEUE_FULL}`);
      return;
    }

    writeQueue.push({ frame, bytes });
    writeQueueBytes += bytes;
    pauseInput();
  };

  const emitOversizedError = () => {
    enqueueWrite(
      JSON.stringify({
        jsonrpc: '2.0',
        id: null,
        error: {
          code: -32600,
          message: 'Request frame exceeds maximum byte limit',
        },
      }),
    );
  };

  const emitParseError = () => {
    enqueueWrite(
      JSON.stringify({
        jsonrpc: '2.0',
        id: null,
        error: {
          code: -32700,
          message: 'Parse error',
        },
      }),
    );
  };

  const dispatchFrame = (frameBuf: Buffer) => {
    if (finished) {
      return;
    }

    const stripped =
      frameBuf.byteLength > 0 && frameBuf[frameBuf.byteLength - 1] === 0x0d
        ? frameBuf.subarray(0, frameBuf.byteLength - 1)
        : frameBuf;

    if (stripped.byteLength === 0) {
      return;
    }

    let line: string;
    try {
      line = utf8Decoder.decode(stripped);
    } catch {
      emitParseError();
      return;
    }

    if (line.trim().length === 0) {
      return;
    }

    if (inFlight.size >= maxInFlight) {
      const busyId = extractSafeBusyErrorId(line);
      enqueueWrite(
        JSON.stringify({
          jsonrpc: '2.0',
          id: busyId,
          error: {
            code: -32000,
            message: 'Server busy: too many concurrent requests',
          },
        }),
      );
      return;
    }

    // Dispatch in frame order; the executor queues send/close per room without
    // blocking other rooms or holding a room queue slot during long-poll waits.
    const task = server
      .handleLine(line)
      .then((responseLine) => {
        if (responseLine !== null) {
          enqueueWrite(responseLine);
        }
      })
      .catch(() => {
        stderrWriter(`[ttlroom-mcp] diag=${STDIO_DIAGNOSTIC_DISPATCH_ERROR}`);
      })
      .finally(() => {
        inFlight.delete(task);
        maybeFinish();
      });

    inFlight.add(task);
  };

  const onData = (chunk: Buffer | string) => {
    if (finished) {
      return;
    }

    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
    let offset = 0;

    while (offset < buf.byteLength) {
      const nlIdx = buf.indexOf(0x0a, offset);
      if (nlIdx !== -1) {
        const segment = buf.subarray(offset, nlIdx);
        offset = nlIdx + 1;

        if (discardingOversized) {
          discardingOversized = false;
          chunks = [];
          bufferedBytes = 0;
          continue;
        }

        if (bufferedBytes + segment.byteLength > maxFrameBytes) {
          chunks = [];
          bufferedBytes = 0;
          emitOversizedError();
          continue;
        }

        const frameBuf =
          chunks.length === 0
            ? segment
            : Buffer.concat([...chunks, segment], bufferedBytes + segment.byteLength);
        chunks = [];
        bufferedBytes = 0;
        dispatchFrame(frameBuf);
      } else {
        const segment = buf.subarray(offset);
        offset = buf.byteLength;

        if (discardingOversized) {
          continue;
        }

        if (bufferedBytes + segment.byteLength > maxFrameBytes) {
          chunks = [];
          bufferedBytes = 0;
          discardingOversized = true;
          emitOversizedError();
          continue;
        }

        if (segment.byteLength > 0) {
          // Copy tail slice so large parent buffers can be garbage-collected immediately.
          chunks.push(Buffer.from(segment));
          bufferedBytes += segment.byteLength;
        }
      }
    }
  };

  const onEnd = () => {
    if (stdinClosed || finished) {
      return;
    }
    if (discardingOversized) {
      discardingOversized = false;
      chunks = [];
      bufferedBytes = 0;
    } else if (bufferedBytes > 0) {
      const frameBuf = chunks.length === 1 ? chunks[0]! : Buffer.concat(chunks, bufferedBytes);
      chunks = [];
      bufferedBytes = 0;
      dispatchFrame(frameBuf);
    }
    stdinClosed = true;
    maybeFinish();
  };

  const onInputError = () => {
    stdinClosed = true;
    maybeFinish();
  };

  const onDrain = () => {
    if (outputClosed || finished) {
      return;
    }
    waitingForDrain = false;

    while (writeQueue.length > 0) {
      const next = writeQueue.shift()!;
      writeQueueBytes -= next.bytes;
      let ok = false;
      try {
        ok = output.write(next.frame);
      } catch {
        onOutputClosed();
        return;
      }
      if (!ok) {
        waitingForDrain = true;
        pauseInput();
        return;
      }
    }

    resumeInputIfReady();
    maybeFinish();
  };

  const onOutputClosed = () => {
    outputClosed = true;
    writeQueue.length = 0;
    writeQueueBytes = 0;
    waitingForDrain = false;
    maybeFinish();
  };

  input.on('data', onData);
  input.on('end', onEnd);
  input.on('close', onEnd);
  input.on('error', onInputError);
  output.on('drain', onDrain);
  output.on('close', onOutputClosed);
  output.on('error', onOutputClosed);

  return {
    closed,
    shutdown: finish,
    getStats: () => ({
      inFlight: inFlight.size,
      pendingWrites: writeQueue.length,
      pendingWriteBytes: writeQueueBytes,
      waitingForDrain,
      inputPaused,
    }),
  };
}
