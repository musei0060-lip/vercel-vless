# vercel-vless

VLESS over WebSocket, running as a Vercel Function.
Written from scratch, pure Node.js built-ins only — zero dependencies,
no template, no framework.

## Files

- `api/vless.js` — the whole server: WebSocket upgrade + RFC 6455 framing
  (by hand) + VLESS header parsing + TCP / UDP relay.
- `vercel.json` — `maxDuration: 300` (the Hobby maximum) and a rewrite
  so the client connects at `/` instead of `/api/vless`.
- `package.json` — metadata only. There is nothing to install.

## Configure

Set one environment variable in the Vercel project:

- `UUID` — the VLESS UUID (v4). The server rejects every handshake
  whose UUID does not match. Never put the UUID in this repo.

## Client

- Address: `<project>.vercel.app`
- Port: `443`
- UUID: the value of `UUID`
- Transport: `ws`, TLS on, path `/`

VLESS link:

```text
vless://<UUID>@<project>.vercel.app:443?encryption=none&security=tls&sni=<project>.vercel.app&type=ws&path=%2F#Vercel-HK
```

## Limits (read before relying on it)

- Vercel Hobby + Fluid compute: one connection lives at most 300 seconds,
  then the platform closes it. Clients (Loon, V2Ray, etc.) reconnect
  automatically, so this works as a backup node, not as a connection
  that stays up forever.
- MUX (command `0x03`) is not supported; the connection is closed.
- Hobby is personal, non-commercial use only, with 100 GB of transfer
  a month — plenty for one person.
