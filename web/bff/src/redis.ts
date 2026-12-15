/**
 * Minimal Redis client (RESP2) on node:net / node:tls, so the BFF keeps zero runtime dependencies.
 *
 * - Commands are pipelined on one connection; replies arrive in order and resolve a FIFO queue.
 * - redis://[user:pass@]host:port/db and rediss:// (TLS) URLs; AUTH and SELECT on connect.
 * - Each command has a timeout; a broken connection fails what is in flight and the next command
 *   reconnects. Callers decide what a failure means (the session store reports it as 503).
 */
import { type Socket, connect as netConnect } from "node:net";
import { connect as tlsConnect } from "node:tls";

export type RespValue = string | number | null | RespValue[];

export class RedisError extends Error {}

interface Pending {
  resolve: (v: RespValue) => void;
  reject: (e: Error) => void;
  timer: NodeJS.Timeout;
}

function encode(args: (string | number)[]): Buffer {
  const parts: Buffer[] = [Buffer.from(`*${args.length}\r\n`)];
  for (const a of args) {
    const b = Buffer.from(String(a), "utf8");
    parts.push(Buffer.from(`$${b.length}\r\n`), b, Buffer.from("\r\n"));
  }
  return Buffer.concat(parts);
}

/** Parse one reply at ``pos``; returns [value, nextPos], or undefined if the buffer is incomplete. */
function parse(buf: Buffer, pos: number): [RespValue | RedisError, number] | undefined {
  const nl = buf.indexOf("\r\n", pos);
  if (nl < 0) return undefined;
  const type = String.fromCharCode(buf[pos]);
  const line = buf.toString("utf8", pos + 1, nl);
  const next = nl + 2;
  switch (type) {
    case "+":
      return [line, next];
    case "-":
      return [new RedisError(line), next];
    case ":":
      return [Number(line), next];
    case "$": {
      const len = Number(line);
      if (len < 0) return [null, next];
      if (buf.length < next + len + 2) return undefined;
      return [buf.toString("utf8", next, next + len), next + len + 2];
    }
    case "*": {
      const n = Number(line);
      if (n < 0) return [null, next];
      const out: RespValue[] = [];
      let p = next;
      for (let i = 0; i < n; i++) {
        const r = parse(buf, p);
        if (!r) return undefined;
        if (r[0] instanceof RedisError) return [r[0], r[1]];
        out.push(r[0]);
        p = r[1];
      }
      return [out, p];
    }
    default:
      throw new RedisError(`unexpected RESP type ${JSON.stringify(type)}`);
  }
}

export class RedisClient {
  private sock: Socket | undefined;
  private ready: Promise<void> | undefined;
  private buf: Buffer = Buffer.alloc(0);
  private readonly queue: Pending[] = [];
  private readonly url: URL;
  private closed = false;
  private readonly timeoutMs: number;

  constructor(url: string, timeoutMs = 1000) {
    this.timeoutMs = timeoutMs;
    this.url = new URL(url);
    if (!["redis:", "rediss:"].includes(this.url.protocol)) throw new Error(`unsupported Redis URL ${this.url.protocol}`);
  }

  async command(...args: (string | number)[]): Promise<RespValue> {
    if (this.closed) throw new RedisError("client closed");
    await this.connect();
    return this.send(args);
  }

  private send(args: (string | number)[]): Promise<RespValue> {
    return new Promise<RespValue>((resolve, reject) => {
      const timer = setTimeout(() => {
        // a reply that never comes would desynchronise the queue: drop the connection
        this.fail(new RedisError(`redis timeout after ${this.timeoutMs} ms`));
      }, this.timeoutMs);
      this.queue.push({ resolve, reject, timer });
      this.sock?.write(encode(args));
    });
  }

  private connect(): Promise<void> {
    if (this.ready) return this.ready;
    this.ready = new Promise<void>((resolve, reject) => {
      const host = this.url.hostname || "127.0.0.1";
      const port = Number(this.url.port || 6379);
      const sock =
        this.url.protocol === "rediss:" ? tlsConnect({ host, port, servername: host }) : netConnect({ host, port });
      sock.setNoDelay(true);
      sock.setTimeout(0);
      this.sock = sock;
      const onError = (e: Error) => {
        reject(e);
        this.fail(e);
      };
      sock.once("error", onError);
      sock.on("data", (chunk: Buffer) => this.onData(chunk));
      sock.on("close", () => this.fail(new RedisError("connection closed")));
      sock.once(this.url.protocol === "rediss:" ? "secureConnect" : "connect", async () => {
        try {
          const user = decodeURIComponent(this.url.username);
          const pass = decodeURIComponent(this.url.password);
          if (pass) await this.send(user ? ["AUTH", user, pass] : ["AUTH", pass]);
          const db = Number(this.url.pathname.slice(1) || 0);
          if (db) await this.send(["SELECT", db]);
          resolve();
        } catch (e) {
          onError(e as Error);
        }
      });
    });
    return this.ready;
  }

  private onData(chunk: Buffer): void {
    this.buf = this.buf.length ? Buffer.concat([this.buf, chunk]) : chunk;
    let pos = 0;
    for (;;) {
      let r: ReturnType<typeof parse>;
      try {
        r = parse(this.buf, pos);
      } catch (e) {
        this.fail(e as Error);
        return;
      }
      if (!r) break;
      pos = r[1];
      const p = this.queue.shift();
      if (!p) continue;
      clearTimeout(p.timer);
      if (r[0] instanceof RedisError) p.reject(r[0]);
      else p.resolve(r[0]);
    }
    this.buf = pos >= this.buf.length ? Buffer.alloc(0) : this.buf.subarray(pos);
  }

  private fail(e: Error): void {
    for (const p of this.queue.splice(0)) {
      clearTimeout(p.timer);
      p.reject(e);
    }
    this.sock?.destroy();
    this.sock = undefined;
    this.ready = undefined; // next command reconnects
    this.buf = Buffer.alloc(0);
  }

  async ping(): Promise<boolean> {
    try {
      return (await this.command("PING")) === "PONG";
    } catch {
      return false;
    }
  }

  close(): void {
    this.closed = true;
    this.fail(new RedisError("client closed"));
  }
}
