# NexTalk-Relay

[![CI](https://github.com/erfanheydarzade/NexTalk-Relay/actions/workflows/ci.yml/badge.svg)](https://github.com/erfanheydarzade/NexTalk-Relay/actions/workflows/ci.yml)
[![Release](https://github.com/erfanheydarzade/NexTalk-Relay/actions/workflows/release.yml/badge.svg)](https://github.com/erfanheydarzade/NexTalk-Relay/releases)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Cloudflare Workers](https://img.shields.io/badge/runtime-Cloudflare%20Workers-f38020?logo=cloudflare&logoColor=white)](https://workers.cloudflare.com/)

> The Cloudflare Workers relay backend for [NexTalk](https://github.com/erfanheydarzade/NexTalk) — an anonymous, one-time, burn-after-read mailbox service that NexTalk clients use to exchange encrypted handshake and message envelopes.

NexTalk-Relay is **not a chat server**. It never sees plaintext, never stores identities, and doesn't know who's talking to whom beyond a pubkey-derived mailbox ID. It's a thin, authenticated, self-expiring mailbox: clients drop encrypted envelopes off, other clients pick them up, and the relay forgets everything on read or TTL expiry, whichever comes first.

- [Prebuilt packages](#prebuilt-packages-no-build-needed) · [Which setup do I need?](#which-setup-do-i-need)
- [Troubleshooting](#troubleshooting)
- [Quick start: single Worker](#quick-start-single-worker-combined) · [Quick start: chat by peer ID (`.ntx`)](#quick-start-chat-by-peer-id-with-the-ntx-transport)
- [Local development](#local-development) · [API reference](#api-reference)
- [Security model](#security-model) · [Scaling to multiple shards](#scaling-to-multiple-shards)
- [Configuration reference](#configuration-reference) · [Repository structure](#repository-structure) · [Releasing](#releasing)

---

## How it fits into NexTalk

NexTalk's protocol runtime (crypto, sessions, ratcheting) lives in the main [NexTalk](https://github.com/erfanheydarzade/NexTalk) Go repo and is completely transport-agnostic. NexTalk-Relay is one such transport: it delivers `offer` / `answer` / `message` envelopes between peers who aren't online at the same time.

```
NexTalk client A  ──encrypt──▶  NexTalk-Relay  ──burn-after-read──▶  NexTalk client B
      (Go)                    (Cloudflare Worker)                        (Go)
```

The relay only ever sees ciphertext-shaped JSON envelopes and the sender's Ed25519 public key. It cannot decrypt anything, and every request is signature-authenticated to stop spoofing and replay.

---

## Prebuilt packages (no build needed)

The NexTalk transport (`.ntx`) is already built for you. Download it from the [**Releases page**](https://github.com/erfanheydarzade/NexTalk-Relay/releases/latest): there is one `.ntx` per OS/CPU, a browser demo package (`nextalk-relay-wasm_<version>_browser.ntx`), and a SHA-256 checksum file (`nextalk-relay_checksums.txt`). You only need Go if you want to change the bridge. Install steps are in the [quick start](#quick-start-chat-by-peer-id-with-the-ntx-transport).

The Cloudflare Workers (shard, router, combined) are deployed from this repo's source with `wrangler`; the releases also include the tagged Worker source.

---

## Which setup do I need?

This repo contains **three deployables**: a **shard** (stores mailboxes), a **router** (decides which shard owns a pubkey and hands out mailbox capabilities), and a **combined** single-file Worker that does both.

| I want to… | Deploy | Client side |
|---|---|---|
| Try it, or use the built-in `worker` mode of the NexTalk CLI | The **combined** Worker (or router + shard) | `nextalk worker listen` with `WORKER_URL` pointing at the router (or the combined Worker) |
| Chat by **peer ID** (`peer connect <id>`, `message send`) through the installable NexTalk transport | **Router + shard**, or the **combined** Worker | Install `nextalk-relay.ntx`, then `transport register-identity` ([quick start](#quick-start-chat-by-peer-id-with-the-ntx-transport)) |
| Scale beyond one KV namespace, possibly across Cloudflare accounts | Several **shards** + one **router** | Same as above ([scaling](#scaling-to-multiple-shards)) |

Every client mode needs a **router** (or the combined Worker): `register` and `resolve` go to the router, and a bare shard cannot create mailboxes because its `/create` only accepts capabilities signed by the router.

---

## Quick start: single Worker (combined)

The fastest path to a working relay for personal use or testing: one Worker, one KV namespace, no separate router.

### 1. Prerequisites
- A [Cloudflare account](https://dash.cloudflare.com/sign-up) (free tier is enough)
- [Node.js](https://nodejs.org/) and `npm`
- [Wrangler CLI](https://developers.cloudflare.com/workers/wrangler/): `npm install -g wrangler`
- Python 3 with `cryptography` (`pip install cryptography`) to run `scripts/generate.py`

### 2. Clone and configure
```bash
git clone https://github.com/erfanheydarzade/NexTalk-Relay.git
cd NexTalk-Relay
python3 scripts/generate.py        # prints SERVER_SECRET, ROUTER_SIGNING_KEY, ROUTER_SIGNING_PUBLIC, ROUTER_SHARED_SECRET

cd combined
cp wrangler.toml.example wrangler.toml
```

### 3. Create the KV namespace
```bash
wrangler kv namespace create MAILBOX_KV
```
Copy the returned `id` into `wrangler.toml` under `[[kv_namespaces]]`. Also set `ROUTER_SIGNING_PUBLIC` under `[vars]` to the public key from step 2, and `SHARD_URLS` to this Worker's own URL once you know it (see `combined/wrangler.toml.example`).

### 4. Set required secrets
```bash
wrangler secret put SERVER_SECRET
wrangler secret put ROUTER_SIGNING_KEY
wrangler secret put ROUTER_SHARED_SECRET   # optional: protects /status and admin endpoints
```
`SERVER_SECRET` derives mailbox IDs from public keys via HMAC, so treat it like any other credential and **don't rotate it casually**: changing it orphans every existing mailbox.

### 5. Deploy
```bash
wrangler deploy
```

You now have a working relay at `https://<your-worker-name>.<your-subdomain>.workers.dev`. Point your NexTalk client's `WORKER_URL` (or the transport's `router_url`) at this URL. To run a separate router and shards instead, see [Scaling to multiple shards](#scaling-to-multiple-shards).

---

## Quick start: chat by peer ID with the `.ntx` transport

Use this when you want `peer connect <peer-id>` to just work. You need a **router** in front of at least one shard (or the combined Worker), plus the installable transport from [`transports/nextalk-relay/`](transports/nextalk-relay/README.md).

**1. Deploy the router and shard(s).** Generate the router secrets with `scripts/generate.py` (or `scripts/generate.html` in a browser), then use each folder's `deploy.bat` or `wrangler deploy`. Shards need the router's public signing key so they can verify capabilities.

**2. Install the transport and point it at your router.** Download the prebuilt `.ntx` for your OS from the [latest release](https://github.com/erfanheydarzade/NexTalk-Relay/releases/latest) (verify it with the release's checksum file), or build it yourself:

```bash
# optional: build from source instead of downloading
cd transports/nextalk-relay && ./package.sh      # -> nextalk-relay.ntx   (Windows: .\package.ps1)
```

```bash
nextalk transport install nextalk-relay.ntx --enable
# …or install by name from the signed release descriptor:
nextalk transport install nextalk-relay --enable
nextalk transport config nextalk-relay '{"router_url":"https://<your-router>.workers.dev"}'
```

PowerShell needs the inner quotes escaped:

```powershell
.\nextalk.exe transport config nextalk-relay '{\"router_url\":\"https://<your-router>.workers.dev\"}'
```

**3. Every person registers their own identity on the same router.** Both sides must do this, not just you.

```bash
nextalk transport register-identity nextalk-relay -i <YOU> --router https://<your-router>.workers.dev
nextalk transport resolve nextalk-relay --to <YOU> --router https://<your-router>.workers.dev   # verify
```

**4. Chat.** In the NexTalk shell:

```
identity load <YOU>
use relay nextalk-relay
peer connect <PEER>        # the peer must have done step 3
transport poll             # both sides poll to finish the handshake
message send <PEER> hello
```

> **`register` vs `register-identity`.** Plain `transport register` mints a mailbox under the bridge's throwaway key. Nobody can derive its address from your peer ID, so it only works if you hand the alias + shard to the sender out-of-band. For `peer connect`, use `register-identity`. Details and the two-user offline scenario are in the [transport README](transports/nextalk-relay/README.md).

---

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `recipient mailbox is not registered on the relay` | The **peer** has no identity mailbox on this router. | They run `transport register-identity` against the **same** router. Check with `transport resolve --to <their-id>`. |
| Registered, but resolve still says "not confirmed to exist" | You registered on a different router (for example local vs deployed), or the router's `SERVER_SECRET` changed. Mailbox IDs are an HMAC of the pubkey keyed with `SERVER_SECRET`, so they differ per router. | Use one router URL everywhere; register again after any secret change. |
| `unknown mailbox alias` / `replay attach …` on every command | NexTalk's saved attachments are stale after you reset the router/shard or wiped local data. | `transport detach nextalk-relay --mailbox <32-hex>` for each, then register again (see the transport README). |
| Router can't reach the shard locally | Router and shard both default to port 8787. | Start the shard with `--port 8788`. See [Local development](#local-development). |
| `timestamp outside allowed skew` / `401` | Client clock differs from the server by more than `MAX_CLOCK_SKEW` (30 s). | Fix the system clock. |
| Messages "disappear" | They are burn-after-read, or the backlog TTL (`TTL_SECONDS`, 14 days) expired. | Use `peek=1` when you only want to look. |

---

## Local development

Run the router and shard side by side:

| Service | Command | Address |
|---|---|---|
| Router | `wrangler dev` (in `router/`) | `http://127.0.0.1:8787` |
| Shard | `wrangler dev --port 8788` (in `shard/`) | `http://127.0.0.1:8788` |

- Set the shard's `SELF_URL` and the router's `SHARD_URLS` to the `8788` address.
- `wrangler dev` keeps its data under `.wrangler/state`. Deleting it, or changing `SERVER_SECRET`, invalidates every registration. Clear NexTalk's stale attachments and register again.
- The combined Worker (`wrangler dev` in `combined/`) serves both the router and shard routes on one address, `http://127.0.0.1:8787` by default.

---

## API reference

All responses are JSON. CORS is intentionally open (`Access-Control-Allow-Origin: *`): there is no cookie/session state, and every write is authenticated by a per-request Ed25519 signature, so there is nothing for a foreign origin to steal.

### Shard

Shards are addressed by opaque `mailbox_id` and never learn the recipient's pubkey. Only the router calls `/create`; clients call `/send`, `/read` and `/exists` directly on the shard the router handed them.

#### `POST /create` (router only)
Create (or no-op if it already exists) a mailbox. The request must carry a capability signed by the router (`ROUTER_SIGNING_KEY`, verified with `ROUTER_SIGNING_PUBLIC`).

```jsonc
// Request body (v2 capability)
{
  "mailbox_id": "<hex, 16-128 chars>",
  "read_secret_hash": "<64-char hex SHA-256 of the read_secret>",
  "cap_version": 2,
  "client_pubkey": "<64-char hex>",
  "cap_nonce": "<string>",
  "cap_exp": 1735689600000,
  "cap_sig": "<router signature>",
  "replica_shard_urls": ["https://..."]
}
```
```jsonc
// Response. expires_in reflects MAILBOX_TTL_SECONDS (the mailbox record's
// sliding TTL), not the shorter message-backlog TTL
{ "mailbox_id": "<mailbox id>", "expires_in": 31536000, "created": true }
```
Calling `/create` again on an existing mailbox is not an error: it returns `"created": false` and slides the mailbox's TTL forward, same as `/send` or `/read`. The legacy v1 capability format (without `cap_version`) is still accepted.

#### `POST /send`
Deliver an encrypted envelope to a mailbox. The signature binds the sender's identity to this exact mailbox and message content, so a captured signature can't be replayed elsewhere.

```jsonc
// Request body
{
  "mailbox_id": "<recipient's opaque mailbox id>",
  "message": "<ciphertext / JSON envelope as a string>",
  "sender": {
    "pubkey": "<sender's 64-char hex pubkey>",
    "timestamp": "<unix ms as string>",
    "signature": "<hex sig over 'send:<senderPubkey>:<mailboxId>:<timestamp>:<sha256(message)>'>"
  },
  "request_id": "<optional; if present the response is shard-signed>"
}
```
```jsonc
// Response
{ "success": true, "queued": 3 }
```

#### `GET /read?mailbox_id=&read_secret=&peek=&request_id=`
Authenticated by the `read_secret` capability handed out at registration (the shard compares its SHA-256 to the stored hash), not by a signature. Burn-after-read by default: fetching a mailbox empties it. Pass `peek=1` to read without consuming.

```jsonc
// Response
{ "messages": [ { "id": "...", "time": 173..., "message": "...", "senderPubkey": "..." } ], "count": 1, "createdAt": 173..., "consumed": true }
```

#### `GET /exists?mailbox_id=`
Returns `{ "exists": true }` if a mailbox with this opaque id exists on the shard, otherwise `404`. This is how the router confirms a mailbox without learning anything about its owner.

#### `GET /health`
Liveness + KV-reachability probe. If `ROUTER_SHARED_SECRET` is set, requires `Authorization: Bearer <secret>`; this is what the router uses to check a shard before routing to it.

Shards also expose `GET /routing_table.json` (the cached, router-signed table) and the internal/admin routes `/server_hello`, `/internal/routing_table`, `/internal/replicate`, `/admin/shard_info`, `/admin/register` and `/admin/rotate_key`; see the header of [`shard/worker.js`](shard/worker.js).

### Router

| Endpoint | Purpose |
|---|---|
| `POST /register` | Prove ownership of a pubkey (Ed25519 signature over `register:<pubkey>:<timestamp>`, ±30 s). The router mints the opaque `mailbox_id` and a random `read_secret` capability, then asks the owning shard to create the mailbox **without telling the shard the pubkey**. Clients cache the response. Safe to repeat for the same pubkey. |
| `GET /resolve?pubkey=<64-hex>` | Where does this pubkey's mailbox live? No ownership proof needed: a pubkey is a public address. Returns `mailbox_id`, `shard_url`, replicas and era. If the router can't confirm the mailbox exists on any known era it still answers, but with a `note` saying so, which is what the NexTalk client reports as "not registered". |
| `GET /routing_table.json` | The signed routing table (shard list, version). |
| `GET /status` | Aggregate health of every configured shard. |

Shard self-registration and admin routes (`/server_hello`, `/pow_challenge`, `/register_shard`, `/rotate_shard_key`, `/admin/push_routing_table`, `/admin/config`) are covered in [`router/router.js`](router/router.js)'s header.

---

## Security model

- **No plaintext, ever.** The relay stores whatever opaque string a client sends as `message`; it has no keys to decrypt anything.
- **Mailbox IDs are not public keys.** IDs are `HMAC-SHA256` of the pubkey keyed with `SERVER_SECRET` (held only by the router), so knowing someone's pubkey doesn't let you enumerate or guess their mailbox ID without the server secret. The shard never learns the recipient's pubkey at all.
- **Every write is authenticated.** `/send` and the router's `/register` require an Ed25519 signature over a specific, purpose-bound message, and the shard's `/create` requires a capability signed by the router. This stops both spoofed sends and replaying a captured request against a different recipient.
- **Replay protection.** Every `(pubkey, timestamp, signature)` triple is cached in KV for the clock-skew window (at least 60 s, the KV minimum), so it can't be reused even if intercepted.
- **Burn-after-read.** Reading a mailbox empties it by default; nothing lingers longer than necessary.
- **Two-tier, TTL-bounded storage.** Unread message backlogs expire after `TTL_SECONDS` (default 14 days) of no one reading them, independent of the mailbox itself. The mailbox record (its pubkey-to-mailbox-id binding) has its own much longer `MAILBOX_TTL_SECONDS` (default 365 days), and that TTL is **sliding**: any `/create`, `/send` or `/read` touching a mailbox renews its full window. An actively-used identity never loses its mailbox; one abandoned for a year is reclaimed automatically. See `worker.js` for the exact accounting.
- **Rate-limited** per authenticated sender identity, per recipient, and per IP: defense in depth against abuse even from rotating IPs.
- **Cross-account trust** (router ↔ shards) is a single shared bearer secret (`ROUTER_SHARED_SECRET`) over HTTPS, since Cloudflare Service Bindings don't work across accounts.

This is a relay, not a security boundary for message *content*. That guarantee comes entirely from NexTalk's client-side end-to-end encryption. The relay's job is transport availability and metadata minimization, not confidentiality of payloads (which it can't read anyway).

---

## Scaling to multiple shards

If one KV namespace and one Worker isn't enough, add more shards behind the router:

1. Deploy additional `shard/` Workers (each with its own KV namespace, optionally in different Cloudflare accounts).
2. In each shard's `wrangler.toml`, set `SHARD_URLS` (the full ring, same order everywhere) and `SELF_URL` (that shard's own URL) so clients can connect directly to their assigned shard and bypass the router's request-rate ceiling.
3. Optionally set the same `ROUTER_SHARED_SECRET` on every shard and on the router (it gates `/health` and the router's `/status`/admin routes). Set `ROUTER_SIGNING_PUBLIC` on every shard.
4. Deploy `router/` with `SHARD_URLS` pointing at every shard.

**Growing the cluster later:** `SHARD_URLS` is append-only. Never reorder or remove existing entries, only add new ones at the end. Set `PRIOR_SHARD_COUNTS` on the router so it can still find mailboxes created under the old shard count (see the rationale in [`router.js`](router/router.js)'s file header). If you forget, existing users show up as "not registered" until they register again. This fallback becomes irrelevant on its own once every pre-resize mailbox has expired under `TTL_SECONDS`.

---

## Configuration reference

Set as `[vars]` in `wrangler.toml` (shard defaults shown; only `ROUTER_SIGNING_PUBLIC` is required):

| Variable | Default | Description |
|---|---|---|
| `MAX_MESSAGES` | `50` | Max queued messages per mailbox |
| `MAX_MSG_BYTES` | `32768` | Max size of a single message body |
| `TTL_SECONDS` | `1209600` (14 days) | Unread **message backlog** TTL: clears unclaimed queued messages, does not delete the mailbox |
| `MAILBOX_TTL_SECONDS` | `31536000` (365 days) | Whole **mailbox record** TTL: sliding, renewed on every `/create`, `/send`, `/read` |
| `MAX_CLOCK_SKEW` | `30000` (30 s) | Allowed timestamp drift / replay window |
| `MAX_SENDS_PER_SENDER` | `30` | Sends per 60 s, keyed by sender identity |
| `MAX_SENDS_PER_TARGET` | `60` | Sends per 60 s, keyed by recipient |
| `MAX_SENDS_PER_IP` | `120` | Sends per 60 s, keyed by IP |
| `MAX_CREATES_PER_IP` | `20` | Mailbox creations per 60 s, keyed by IP |
| `MAX_REPLICATES_PER_ORIGIN` | `200` | Replication pushes per 60 s accepted from one origin shard |
| `ROUTER_SIGNING_PUBLIC` | none (**required**) | Router's public Ed25519 key (hex); verifies capabilities |
| `ROUTER_URL` | none | Router's public base URL (self-registration only) |
| `SHARD_URLS` | none | JSON array of shard URLs (multi-shard only) |
| `SELF_URL` | none | This shard's own URL (multi-shard/self-registration only) |

Router-only variables (see `router/wrangler.toml.example` and the header of `router.js` for defaults):

| Variable | Purpose |
|---|---|
| `SHARD_URLS` | The shard ring, append-only |
| `PRIOR_SHARD_COUNTS` | Historical shard counts, so older mailboxes can still be found after a resize |
| `REPLICATION_FACTOR` | How many shards hold each mailbox (default `1`) |
| `ROUTING_TABLE_VERSION` | Bump it when `SHARD_URLS` changes, then trigger `POST /admin/push_routing_table` (or wait for the next cron push: every 5 minutes for `router/`, every 10 for `combined/`) |
| `SHARD_POW_DIFFICULTY_BITS`, `MAX_REGISTERED_SHARDS` | Proof-of-work difficulty (default 20 bits) and cap (default 200) for shard self-registration (`scripts/solve.py`) |

Secrets (set via `wrangler secret put`, never in `wrangler.toml`):

| Secret | Required on | Purpose |
|---|---|---|
| `SERVER_SECRET` | the router (or combined Worker) only | HMAC key for deriving mailbox IDs. Shards never see it. **Rotating it orphans every mailbox.** |
| `ROUTER_SIGNING_KEY` | router (or combined Worker) | Signs mailbox capabilities and the routing table |
| `ROUTER_SHARED_SECRET` | optional, on the router and shards | Gates `/health` on shards and `/status` and admin routes on the router |

`ROUTER_SIGNING_PUBLIC` is a public **var**, not a secret: set it in `wrangler.toml` on every shard (and the router) to the public half generated together with `ROUTER_SIGNING_KEY` by `scripts/generate.py`.

The router **optionally** takes a KV binding named `ROUTER_ADMIN_KV`; without it, shard topology comes only from `SHARD_URLS` and self-registration is unavailable.

---

## Repository structure

```
NexTalk-Relay/
├── shard/
│   ├── worker.js              # Mailbox logic: /create, /send, /read, /health
│   ├── deploy.bat             # Windows setup/deploy helper (menu-driven)
│   └── wrangler.toml.example  # Copy to wrangler.toml and fill in
├── router/
│   ├── router.js              # Multi-shard router: /routing_table.json, /register, /resolve
│   ├── deploy.bat             # Windows setup/deploy helper (menu-driven)
│   └── wrangler.toml.example  # Copy to wrangler.toml and fill in
├── combined/
│   ├── worker.js              # Single-file shard + router for simple one-Worker deployments
│   └── wrangler.toml.example  # Config for the combined deployment
├── transports/
│   ├── nextalk-relay/         # Installable NexTalk transport (.ntx): courier bridge,
│   │   │                      #   manifest, package scripts (see its README)
│   │   ├── manifest.json      # Package metadata (manifest.windows.json for .exe)
│   │   ├── bridge/            # Go stdio-RPC ↔ Relay-JSON bridge (message ops 1–10)
│   │   ├── wasm/              # Browser (.wasm) package of the extension (loopback queue)
│   │   ├── easy-install.json  # Easy Install descriptor
│   │   └── package.sh / package.ps1   # Build nextalk-relay.ntx
│   ├── build-wasm.mjs         # Build every browser package -> transports/dist (Node only)
│   ├── tools/                 # .ntx packer, manifest validator, WASM ABI v1 verifier
│   └── test/                  # Offline tests for the browser packages
├── scripts/
│   ├── generate.py            # Generate all Router secrets (SERVER_SECRET, signing keypair)
│   ├── generate.html          # Browser-based version of the same generator
│   └── solve.py               # Solve the PoW challenge locally for shard self-registration
├── registry/                  # Extension-registry publisher list (see its README)
├── docs/
│   ├── RELEASING.md           # How to cut a release
│   └── SECURITY.md
└── .github/
    ├── workflows/
    │   ├── ci.yml             # Worker syntax + wrangler dry-run, bridge tests/govulncheck, browser package checks
    │   └── release.yml        # Button-triggered release with auto-generated changelog
    ├── CONTRIBUTING.md
    ├── FUNDING.yml
    ├── SECURITY.md
    └── PULL_REQUEST_TEMPLATE.md
```

---

## Releasing

Releases are cut with one button; see [`docs/RELEASING.md`](docs/RELEASING.md). Each immutable release contains the tagged Worker source revision plus six cross-platform `.ntx` courier transport bundles, the browser (`.wasm`) extension bundle, and a SHA-256 checksum file (`nextalk-relay_checksums.txt`) covering all seven. The release notes are generated automatically from the commits included in the release.

## Interop with the NexTalk transport runtime

NexTalk clients reach this relay in two ways, and both flow through the same shared dispatch (`internal/dispatch`) as every external transport, so an offer, answer or message behaves identically no matter which transport carried it:

- the built-in **`worker`** transport (`WORKER_URL`): talks to a shard directly (`nextalk worker listen`);
- the installable **`nextalk-relay`** transport (`.ntx`): talks to the router and shards ([quick start](#quick-start-chat-by-peer-id-with-the-ntx-transport)). It is message-only and uses the same pattern as FileRelay's `transports/filerelay/`.

This relay stays the JSON API above. The binary-first [FileRelay](https://github.com/erfanheydarzade/NexTalk-FileRelay) is a separate transport with its own repo, wire protocol and runnable server (`filerelayd`). You can run both side by side during migration (`nextalk worker listen` for this relay, `nextalk transport poll filerelay` for FileRelay), with history shared per identity.

The bridge signs with its own courier/scoped keys (never your identity key) and hands NexTalk deterministic 16-byte mailbox aliases for the relay's 32-byte mailbox IDs. See [`transports/nextalk-relay/README.md`](transports/nextalk-relay/README.md) for the trust model, aliasing and the two-user scenario.

---

## Status

Research-grade relay backend, developed alongside NexTalk. Not independently security-audited. Review [`shard/worker.js`](shard/worker.js) and [`router/router.js`](router/router.js) yourself before relying on this for anything sensitive. Portions of this codebase were developed with AI assistance.

Found a security issue? See [`.github/SECURITY.md`](.github/SECURITY.md) and please report privately, not as a public issue.

## License

Apache License 2.0. See [LICENSE](LICENSE).