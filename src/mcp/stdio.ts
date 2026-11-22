import type { JsonRpcRequest, JsonRpcResponse } from './handler.js';

/**
 * MCP uses LSP-style Content-Length framing over stdio.
 * This loop also accepts one JSON object per line for easier local testing.
 * Framing is chosen from the first bytes: a Content-Length header selects
 * framed mode; otherwise messages are newline-delimited JSON.
 */
export async function runStdioLoop(
  handler: (request: JsonRpcRequest) => Promise<JsonRpcResponse | undefined>,
  input: NodeJS.ReadableStream = process.stdin,
  output: NodeJS.WritableStream = process.stdout,
): Promise<void> {
  let buffer: Buffer = Buffer.from([]);
  let mode: 'unknown' | 'framed' | 'lines' = 'unknown';

  const consume = async (): Promise<void> => {
    if (mode === 'unknown') {
      if (buffer.length === 0) return;
      const start = buffer.subarray(0, Math.min(buffer.length, 32)).toString('utf8');
      if (/^content-length\s*:/i.test(start)) {
        mode = 'framed';
      } else if (buffer.includes(0x0a)) {
        mode = 'lines';
      }
    }
    if (mode === 'framed') {
      buffer = Buffer.from(await drainFramed(handler, output, buffer));
    } else if (mode === 'lines') {
      buffer = Buffer.from(await drainLines(handler, output, buffer));
    }
  };

  for await (const chunk of input as AsyncIterable<Buffer | string>) {
    buffer = Buffer.from(
      Buffer.concat([buffer, typeof chunk === 'string' ? Buffer.from(chunk) : chunk]),
    );
    await consume();
  }
  // Flush a trailing line without a newline, if any.
  if (mode === 'unknown' && buffer.length > 0) {
    mode = /^content-length\s*:/i.test(buffer.toString('utf8')) ? 'framed' : 'lines';
  }
  if (mode === 'lines' && buffer.length > 0) {
    await dispatch(handler, buffer.toString('utf8'), output, false);
    buffer = Buffer.alloc(0);
  }
  if (mode === 'framed') {
    await consume();
  }
}

async function drainFramed(
  handler: (request: JsonRpcRequest) => Promise<JsonRpcResponse | undefined>,
  output: NodeJS.WritableStream,
  startBuf: Buffer,
): Promise<Buffer> {
  let buffer = startBuf;
  while (true) {
    const headerEnd = buffer.indexOf('\r\n\r\n');
    if (headerEnd === -1) break;
    const header = buffer.subarray(0, headerEnd).toString('utf8');
    const match = /Content-Length:\s*(\d+)/i.exec(header);
    if (!match || match[1] === undefined) {
      buffer = Buffer.from(buffer.subarray(headerEnd + 4));
      continue;
    }
    const length = Number(match[1]);
    const start = headerEnd + 4;
    if (buffer.length < start + length) break;
    const body = buffer.subarray(start, start + length).toString('utf8');
    buffer = Buffer.from(buffer.subarray(start + length));
    await dispatch(handler, body, output, true);
  }
  return buffer;
}

async function drainLines(
  handler: (request: JsonRpcRequest) => Promise<JsonRpcResponse | undefined>,
  output: NodeJS.WritableStream,
  startBuf: Buffer,
): Promise<Buffer> {
  const text = startBuf.toString('utf8');
  const endsWithNewline = text.endsWith('\n');
  const rawLines = text.split('\n');
  const remainder = endsWithNewline ? '' : (rawLines.pop() ?? '');
  for (const line of rawLines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    await dispatch(handler, trimmed, output, false);
  }
  return Buffer.from(remainder, 'utf8');
}

async function dispatch(
  handler: (request: JsonRpcRequest) => Promise<JsonRpcResponse | undefined>,
  body: string,
  output: NodeJS.WritableStream,
  framed: boolean,
): Promise<void> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(body) as unknown;
  } catch {
    writeMessage(
      output,
      {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: 'Parse error' },
      },
      framed,
    );
    return;
  }
  const request = parsed as JsonRpcRequest;
  const response = await handler(request);
  if (response) writeMessage(output, response, framed);
}

function writeMessage(
  output: NodeJS.WritableStream,
  message: JsonRpcResponse,
  framed: boolean,
): void {
  const json = JSON.stringify(message);
  if (framed) {
    output.write(`Content-Length: ${Buffer.byteLength(json, 'utf8')}\r\n\r\n${json}`);
  } else {
    output.write(`${json}\n`);
  }
}
