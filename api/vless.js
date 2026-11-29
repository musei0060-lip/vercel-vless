// api/vless.js
// VLESS over WebSocket, running as a Vercel Function.
// Written from scratch. Pure Node.js built-ins only — zero dependencies.
//
// Protocol (VLESS):
//   Client -> server, first bytes of the stream:
//     [0]     version, 0x00
//     [1..16] UUID, 16 bytes, must match the UUID env var
//     [17]    addon length (usually 0x00)
//     [18..]  addon bytes
//     next    command: 0x01 = TCP, 0x02 = UDP, 0x03 = MUX (rejected)
//     next 2  port, big-endian
//     next 1  address type: 0x01 = IPv4, 0x02 = domain, 0x03 = IPv6
//     next    address bytes
//     rest    first payload chunk
//   Server -> client:
//     [0x00, 0x00] (version + empty addon), then the raw relayed stream.
//
// WebSocket framing (RFC 6455) is implemented here by hand:
// client frames are masked, server frames are not.
//
// Limits to know:
//   Vercel Hobby + Fluid compute: a connection lives at most 300 seconds,
//   then the platform closes it and the client must reconnect. Loon and
//   other V2Ray clients reconnect automatically, so this works as a
//   backup node, not as a connection that stays up forever.

import http from 'node:http';
import net from 'node:net';
import dgram from 'node:dgram';
import crypto from 'node:crypto';

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const CONNECT_TIMEOUT_MS = 10_000;
const UDP_IDLE_TIMEOUT_MS = 60_000;
const MAX_FRAME_BYTES = 16 * 1024 * 1024;

// ---- UUID comes from the environment, never hard-coded here ----
function parseUuid(text) {
  const hex = String(text || '').trim().toLowerCase().replace(/-/g, '');
  if (!/^[0-9a-f]{32}$/.test(hex)) return null;
  return Buffer.from(hex, 'hex');
}
const UUID = parseUuid(process.env.UUID);
if (!UUID) {
  console.warn('[vless] UUID env var is missing or invalid; every handshake will be rejected.');
}

// ---- plain HTTP: health check ----
const server = http.createServer((req, res) => {
  res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
  res.end('vless-ws ok\n');
});
server.on('clientError', (err, socket) => {
  try { socket.destroy(); } catch { /* ignore */ }
});

// ---- WebSocket upgrade ----
server.on('upgrade', (req, socket, head) => {
  try {
    const key = req.headers['sec-websocket-key'];
    const upgrade = String(req.headers.upgrade || '').toLowerCase();
    if (!key || upgrade !== 'websocket') {
      socket.destroy();
      return;
    }
    const accept = crypto.createHash('sha1').update(key + WS_GUID).digest('base64');
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n' +
      'Upgrade: websocket\r\n' +
      'Connection: Upgrade\r\n' +
      `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
    );
    new WsConnection(socket, head);
  } catch {
    try { socket.destroy(); } catch { /* ignore */ }
  }
});

// ---- one WebSocket connection: frame parser + sender ----
class WsConnection {
  constructor(socket, head) {
    this.socket = socket;
    this.buf = head && head.length ? Buffer.from(head) : Buffer.alloc(0);
    this.fragments = null; // fragmented message parts
    this.fragmentOpcode = 0;
    this.session = null;
    this.closed = false;
    socket.on('data', (chunk) => this.onData(chunk));
    socket.on('close', () => this.close());
    socket.on('error', () => this.close());
  }

  onData(chunk) {
    if (this.closed) return;
    this.buf = this.buf.length ? Buffer.concat([this.buf, chunk]) : chunk;
    this.drainFrames();
  }

  drainFrames() {
    while (!this.closed) {
      if (this.buf.length < 2) return;
      const b0 = this.buf[0];
      const b1 = this.buf[1];
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;
      let off = 2;
      if (len === 126) {
        if (this.buf.length < 4) return;
        len = this.buf.readUInt16BE(2);
        off = 4;
      } else if (len === 127) {
        if (this.buf.length < 10) return;
        const hi = this.buf.readUInt32BE(2);
        const lo = this.buf.readUInt32BE(6);
        if (hi !== 0 || lo > MAX_FRAME_BYTES) {
          this.close();
          return;
        }
        len = lo;
        off = 10;
      }
      if (len > MAX_FRAME_BYTES) {
        this.close();
        return;
      }
      let mask = null;
      if (masked) {
        if (this.buf.length < off + 4) return;
        mask = this.buf.subarray(off, off + 4);
        off += 4;
      }
      if (this.buf.length < off + len) return;
      let payload = this.buf.subarray(off, off + len);
      this.buf = this.buf.subarray(off + len);
      if (masked) {
        payload = Buffer.from(payload);
        for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
      }
      this.onFrame(fin, opcode, payload);
    }
  }

  onFrame(fin, opcode, payload) {
    if (opcode === 0x9) {
      // ping -> pong with the same payload
      this.sendFrame(payload, 0xa);
      return;
    }
    if (opcode === 0xa) return; // pong, ignore
    if (opcode === 0x8) {
      // close -> echo a close frame, then tear down
      this.sendClose();
      this.close();
      return;
    }
    if (opcode === 0x0) {
      // continuation of a fragmented message
      if (!this.fragments) {
        this.close();
        return;
      }
      this.fragments.push(payload);
      if (fin) {
        const msg = Buffer.concat(this.fragments);
        const op = this.fragmentOpcode;
        this.fragments = null;
        this.onMessage(op, msg);
      }
      return;
    }
    if (opcode === 0x1 || opcode === 0x2) {
      // text / binary
      if (!fin) {
        this.fragments = [payload];
        this.fragmentOpcode = opcode;
        return;
      }
      this.onMessage(opcode, payload);
      return;
    }
    this.close(); // unknown opcode
  }

  onMessage(opcode, payload) {
    if (!this.session) this.session = new VlessSession(this);
    this.session.onWsMessage(payload);
  }

  sendFrame(payload, opcode = 0x2) {
    if (this.closed) return;
    const len = payload.length;
    let header;
    if (len < 126) {
      header = Buffer.from([0x80 | opcode, len]);
    } else if (len < 65536) {
      header = Buffer.alloc(4);
      header[0] = 0x80 | opcode;
      header[1] = 126;
      header.writeUInt16BE(len, 2);
    } else {
      header = Buffer.alloc(10);
      header[0] = 0x80 | opcode;
      header[1] = 127;
      header.writeBigUInt64BE(BigInt(len), 2);
    }
    try {
      this.socket.write(Buffer.concat([header, payload]));
    } catch {
      this.close();
    }
  }

  sendClose() {
    if (this.closed) return;
    try {
      this.socket.write(Buffer.from([0x88, 0x00]));
    } catch { /* ignore */ }
  }

  close() {
    if (this.closed) return;
    this.closed = true;
    try {
      this.socket.destroy();
    } catch { /* ignore */ }
    if (this.session) this.session.close();
  }
}

// ---- one VLESS session: header parse + TCP / UDP relay ----
class VlessSession {
  constructor(conn) {
    this.conn = conn;
    this.headerDone = false;
    this.buf = Buffer.alloc(0);
    this.tcp = null;
    this.tcpConnected = false;
    this.pendingWrites = [];
    this.udp = null;
    this.udpTarget = null;
    this.udpTimer = null;
    this.headerSent = false;
    this.closed = false;
  }

  onWsMessage(payload) {
    if (this.closed) return;
    if (!this.headerDone) {
      this.buf = Buffer.concat([this.buf, payload]);
      this.tryParseHeader();
      return;
    }
    this.relayToTarget(payload);
  }

  tryParseHeader() {
    const b = this.buf;
    if (b.length < 19) return;
    if (b[0] !== 0x00) return this.reject();
    if (!UUID || !b.subarray(1, 17).equals(UUID)) return this.reject();
    const addonLen = b[17];
    const p = 18 + addonLen; // offset of command
    if (b.length < p + 4) return;
    const command = b[p];
    const port = b.readUInt16BE(p + 1);
    const addrType = b[p + 3];
    let addrEnd = -1;
    let host = '';
    if (addrType === 0x01) {
      if (b.length < p + 8) return;
      host = `${b[p + 4]}.${b[p + 5]}.${b[p + 6]}.${b[p + 7]}`;
      addrEnd = p + 8;
    } else if (addrType === 0x02) {
      if (b.length < p + 5) return;
      const n = b[p + 4];
      if (b.length < p + 5 + n) return;
      host = b.subarray(p + 5, p + 5 + n).toString('utf8');
      addrEnd = p + 5 + n;
    } else if (addrType === 0x03) {
      if (b.length < p + 20) return;
      const parts = [];
      for (let i = 0; i < 8; i++) parts.push(b.readUInt16BE(p + 4 + i * 2).toString(16));
      host = parts.join(':');
      addrEnd = p + 20;
    } else {
      return this.reject();
    }
    if (!host || port === 0) return this.reject();
    this.headerDone = true;
    const firstPayload = b.subarray(addrEnd);
    this.buf = Buffer.alloc(0);
    if (command === 0x01) {
      this.startTcp(host, port, firstPayload);
    } else if (command === 0x02) {
      this.startUdp(host, port, firstPayload, addrType);
    } else {
      // MUX and anything else: not supported
      this.reject();
    }
  }

  sendResponseHeader() {
    if (this.headerSent) return;
    this.headerSent = true;
    this.conn.sendFrame(Buffer.from([0x00, 0x00]));
  }

  startTcp(host, port, firstPayload) {
    const tcp = net.connect({ host, port });
    this.tcp = tcp;
    const timeout = setTimeout(() => {
      if (!this.tcpConnected) this.close();
    }, CONNECT_TIMEOUT_MS);
    tcp.on('connect', () => {
      clearTimeout(timeout);
      this.tcpConnected = true;
      this.sendResponseHeader();
      for (const chunk of this.pendingWrites) tcp.write(chunk);
      this.pendingWrites = [];
    });
    tcp.on('data', (chunk) => {
      this.conn.sendFrame(chunk);
    });
    const fail = () => this.close();
    tcp.on('error', fail);
    tcp.on('close', fail);
    if (firstPayload.length) this.pendingWrites.push(firstPayload);
  }

  startUdp(host, port, firstPayload, addrType) {
    const family = addrType === 0x03 ? 'udp6' : 'udp4';
    let udp;
    try {
      udp = dgram.createSocket(family);
    } catch {
      return this.reject();
    }
    this.udp = udp;
    this.udpTarget = { host, port };
    this.sendResponseHeader();
    const armIdleTimer = () => {
      if (this.udpTimer) clearTimeout(this.udpTimer);
      this.udpTimer = setTimeout(() => this.close(), UDP_IDLE_TIMEOUT_MS);
    };
    armIdleTimer();
    udp.on('message', (msg) => {
      armIdleTimer();
      const out = Buffer.alloc(2 + msg.length);
      out.writeUInt16BE(msg.length, 0);
      msg.copy(out, 2);
      this.conn.sendFrame(out);
    });
    udp.on('error', () => this.close());
    this.relayUdp(firstPayload);
  }

  relayUdp(payload) {
    if (!this.udp || !this.udpTarget) return;
    let off = 0;
    while (off + 2 <= payload.length) {
      const n = payload.readUInt16BE(off);
      off += 2;
      if (off + n > payload.length) break;
      const datagram = payload.subarray(off, off + n);
      off += n;
      try {
        this.udp.send(datagram, this.udpTarget.port, this.udpTarget.host);
      } catch { /* ignore */ }
    }
    if (this.udpTimer) {
      clearTimeout(this.udpTimer);
      this.udpTimer = setTimeout(() => this.close(), UDP_IDLE_TIMEOUT_MS);
    }
  }

  relayToTarget(payload) {
    if (this.tcp) {
      if (this.tcpConnected) {
        this.tcp.write(payload);
      } else {
        this.pendingWrites.push(payload);
      }
      return;
    }
    if (this.udp) {
      this.relayUdp(payload);
    }
  }

  reject() {
    this.close();
  }

  close() {
    if (this.closed) return;
    this.closed = true;
    if (this.udpTimer) clearTimeout(this.udpTimer);
    if (this.tcp) {
      try {
        this.tcp.destroy();
      } catch { /* ignore */ }
      this.tcp = null;
    }
    if (this.udp) {
      try {
        this.udp.close();
      } catch { /* ignore */ }
      this.udp = null;
    }
    this.conn.close();
  }
}

export default server;
