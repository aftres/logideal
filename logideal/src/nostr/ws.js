// 最小 WebSocket 客户端（RFC 6455）。优先用 Node 22+ 自带的 WebSocket；
// 老版本 Node 走这里的手写实现，保持「零依赖」这条底线。
// 只支持客户端：文本、二进制、ping/pong、close、分片重组。够 Nostr 用。
import { EventEmitter } from 'node:events';
import { createHash, randomBytes } from 'node:crypto';
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const MAX_MESSAGE = 2 * 1024 * 1024;

function encodeFrame(payload) {
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.from([0x81, 0x80 | len]);
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x81;
    header[1] = 0x80 | 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x81;
    header[1] = 0x80 | 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  const mask = randomBytes(4);
  const masked = Buffer.alloc(len);
  for (let i = 0; i < len; i += 1) masked[i] = payload[i] ^ mask[i % 4];
  return Buffer.concat([header, mask, masked]);
}

function wrapNative(ws, emitter) {
  ws.addEventListener('open', () => emitter.emit('open'));
  ws.addEventListener('message', (ev) => emitter.emit('message', String(ev.data)));
  ws.addEventListener('error', () => emitter.emit('error', new Error('websocket error')));
  ws.addEventListener('close', (ev) => emitter.emit('close', ev.code ?? 1006, ev.reason ?? ''));
  return {
    on: emitter.on.bind(emitter),
    send: (text) => ws.send(text),
    close: () => { try { ws.close(); } catch { /* already closed */ } },
  };
}

function rawConnect(urlString) {
  const u = new URL(urlString);
  if (u.protocol !== 'wss:' && u.protocol !== 'ws:') throw new Error(`unsupported websocket url: ${urlString}`);
  const secure = u.protocol === 'wss:';
  const emitter = new EventEmitter();
  const key = randomBytes(16).toString('base64');
  const expected = createHash('sha1').update(key + GUID).digest('base64');

  const req = (secure ? httpsRequest : httpRequest)({
    host: u.hostname,
    port: u.port || (secure ? 443 : 80),
    path: (u.pathname || '/') + (u.search || ''),
    method: 'GET',
    agent: false,
    headers: {
      Connection: 'Upgrade',
      Upgrade: 'websocket',
      'Sec-WebSocket-Key': key,
      'Sec-WebSocket-Version': '13',
    },
    servername: secure ? u.hostname : undefined,
  });

  const socketRef = { socket: null, closed: false };
  const fail = (message) => {
    if (socketRef.closed) return;
    socketRef.closed = true;
    emitter.emit('error', new Error(message));
    try { socketRef.socket?.destroy(); } catch { /* ignore */ }
  };

  req.on('response', (res) => fail(`websocket upgrade refused (HTTP ${res.statusCode})`));
  req.on('error', (e) => fail(`websocket connect failed: ${e.message}`));
  req.on('upgrade', (res, socket, head) => {
    if (res.headers['sec-websocket-accept'] !== expected) return fail('websocket handshake mismatch');
    socketRef.socket = socket;
    socket.setNoDelay(true);
    let buf = head && head.length ? Buffer.from(head) : Buffer.alloc(0);
    let fragments = [];
    let fragmentOpcode = 0;

    const sendRaw = (opcode, payload) => {
      const base = encodeFrame(payload);
      base[0] = 0x80 | opcode; // 覆盖 opcode（只改控制帧用）
      socket.write(base);
    };

    socket.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      for (;;) {
        if (buf.length < 2) return;
        const b0 = buf[0];
        const b1 = buf[1];
        const fin = (b0 & 0x80) !== 0;
        const opcode = b0 & 0x0f;
        const masked = (b1 & 0x80) !== 0;
        let len = b1 & 0x7f;
        let off = 2;
        if (len === 126) {
          if (buf.length < 4) return;
          len = buf.readUInt16BE(2);
          off = 4;
        } else if (len === 127) {
          if (buf.length < 10) return;
          len = Number(buf.readBigUInt64BE(2));
          off = 10;
        }
        if (len > MAX_MESSAGE) return fail('websocket message too large');
        let maskKey = null;
        if (masked) {
          if (buf.length < off + 4) return;
          maskKey = buf.subarray(off, off + 4);
          off += 4;
        }
        if (buf.length < off + len) return;
        let payload = Buffer.from(buf.subarray(off, off + len));
        buf = buf.subarray(off + len);
        if (maskKey) for (let i = 0; i < payload.length; i += 1) payload[i] ^= maskKey[i % 4];

        if (opcode === 0x9) { sendRaw(0xa, payload); continue; } // ping → pong
        if (opcode === 0xa) continue;
        if (opcode === 0x8) {
          try { sendRaw(0x8, Buffer.alloc(0)); } catch { /* ignore */ }
          socket.end();
          if (!socketRef.closed) { socketRef.closed = true; emitter.emit('close', 1000, ''); }
          return;
        }
        if (opcode === 0x0) {
          fragments.push(payload);
          if (fragments.reduce((n, b) => n + b.length, 0) > MAX_MESSAGE) return fail('websocket message too large');
          if (fin) {
            const whole = Buffer.concat(fragments);
            fragments = [];
            if (fragmentOpcode === 0x1) emitter.emit('message', whole.toString('utf8'));
          }
          continue;
        }
        if (opcode === 0x1 || opcode === 0x2) {
          if (fin) {
            if (opcode === 0x1) emitter.emit('message', payload.toString('utf8'));
          } else {
            fragments = [payload];
            fragmentOpcode = opcode;
          }
          continue;
        }
        // 其他 opcode 忽略
      }
    });

    socket.on('close', () => {
      if (socketRef.closed) return;
      socketRef.closed = true;
      emitter.emit('close', 1006, '');
    });
    socket.on('error', (e) => fail(`websocket error: ${e.message}`));
    emitter.emit('open');
  });

  req.end();

  return {
    on: emitter.on.bind(emitter),
    send: (text) => {
      if (!socketRef.socket) throw new Error('websocket is not open');
      const frame = encodeFrame(Buffer.from(String(text), 'utf8'));
      socketRef.socket.write(frame);
    },
    close: () => {
      if (socketRef.closed) return;
      socketRef.closed = true;
      try {
        if (socketRef.socket) {
          socketRef.socket.write(Buffer.from([0x88, 0x80, 0, 0, 0, 0]));
          socketRef.socket.end();
        }
      } catch { /* ignore */ }
    },
  };
}

export function openWebSocket(url, opts = {}) {
  const emitter = new EventEmitter();
  const Impl = opts.WebSocketImpl ?? (typeof globalThis.WebSocket === 'function' ? globalThis.WebSocket : null);
  if (Impl && !opts.forceRaw) return wrapNative(new Impl(url), emitter);
  return rawConnect(url);
}
