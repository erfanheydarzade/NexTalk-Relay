# NexTalk-Relay

[![CI](https://github.com/erfanheydarzade/NexTalk-Relay/actions/workflows/ci.yml/badge.svg)](https://github.com/erfanheydarzade/NexTalk-Relay/actions/workflows/ci.yml)
[![Release](https://github.com/erfanheydarzade/NexTalk-Relay/actions/workflows/release.yml/badge.svg)](https://github.com/erfanheydarzade/NexTalk-Relay/releases)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Cloudflare Workers](https://img.shields.io/badge/runtime-Cloudflare%20Workers-f38020?logo=cloudflare&logoColor=white)](https://workers.cloudflare.com/)

> The Cloudflare Workers relay backend for [NexTalk](https://github.com/erfanheydarzade/NexTalk) — a pseudonymous, TTL-bounded mailbox relay that NexTalk clients use to exchange end-to-end encrypted handshake and message envelopes.

NexTalk-Relay is **not a chat server** and does not decrypt end-to-end encrypted payloads. It does store routing and delivery metadata, including sender public keys. For v2 mailbox creation, the Router also sends `client_pubkey` to the Shard as part of the signed create capability, and the Shard stores that public key with the mailbox. The service does not need or receive users' identity private keys. Message backlogs are burn-after-read by default and TTL-bounded; mailbox records have a separate, longer sliding TTL.

- [Prebuilt packages](#prebuilt-packages-no-build-needed) · [Which setup do I need?](#which-setup-do-i-need)
- [Troubleshooting](#troubleshooting)
- [Quick start: shard component](#quick-start-shard-component-not-a-client-endpoint) · [Quick start: chat by peer ID (`.ntx`)](#quick-start-chat-by-peer-id-with-the-ntx-transport)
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

The Shard stores opaque message envelopes plus delivery metadata such as mailbox IDs and sender public keys; v2 mailbox creation also supplies the mailbox owner's public key to the Shard. It cannot decrypt correctly implemented E2E ciphertext. Authentication depends on the endpoint: clients sign `/register` and `/send`, the Router signs `/create` capabilities, and `/read` uses a bearer `read_secret`.

---

## Prebuilt packages (no build needed)

The NexTalk transport (`.ntx`) is already built for you. Download it from the [**Releases page**](https://github.com/erfanheydarzade/NexTalk-Relay/releases/latest): there are native `.ntx` packages for supported OS/CPU targets and a browser package named `nextalk-relay-wasm_{version}_browser.ntx`. That browser artifact is an in-tab loopback demonstration only; it does not connect to a Router or remote Shard. A SHA-256 checksum file is included. You only need Go if you want to change the native bridge. Install steps are in the [quick start](#quick-start-chat-by-peer-id-with-the-ntx-transport).

The Cloudflare Workers (shard, router, combined) are deployed from this repo's source with `wrangler`; the releases also include the tagged Worker source.

---

## Which setup do I need?

This repo contains **three deployables**: a **shard** (stores mailboxes), a **router** (decides which shard owns a pubkey and hands out mailbox capabilities), and a **combined** single-file Worker that does both.

| I want to… | Deploy | Client side |
|---|---|---|
| Use the built-in `worker` mode of the NexTalk CLI | **Router + shard**, or the **combined** Worker | Set `WORKER_URL` to the Router URL or combined Worker URL; do not point it at a bare Shard |
| Chat by **peer ID** (`peer connect <id>`, `message send`) through the installable NexTalk transport | **Router + shard**, or the **combined** Worker | Install `nextalk-relay.ntx`, then set `router_url` to the Router or combined Worker URL ([quick start](#quick-start-chat-by-peer-id-with-the-ntx-transport)) |
| Scale beyond one KV namespace, possibly across Cloudflare accounts | Several **shards** + one **router** | Same as above ([scaling](#scaling-to-multiple-shards)) |

The `.ntx` transport needs the **router**: its `register` and `resolve` calls go to the router, not to a bare shard.

---

## Quick start: shard component (not a client endpoint)

A Shard is the storage component, not a complete NexTalk client endpoint. The built-in `nextalk worker` client and the installable `.ntx` transport call Router endpoints (`/register` and `/resolve`), so they need a Router in front of one or more Shards, or the single-Worker `combined/` deployment. A bare Shard URL is not a valid `WORKER_URL` or `router_url`.

### 1. Prerequisites
- A [Cloudflare account](https://dash.cloudflare.com/sign-up)
- [Node.js](https://nodejs.org/) and `npm`
- [Wrangler CLI](https://developers.cloudflare.com/workers/wrangler/): `npm install -g wrangler`

### 2. Clone and configure
```bash
git clone https://github.com/erfanheydarzade/NexTalk-Relay.git
cd NexTalk-Relay/shard
cp wrangler.toml.example wrangler.toml
```

### 3. Create the Shard KV namespace
```bash
wrangler kv namespace create MAILBOX_KV
```
Copy the returned `id` into `wrangler.toml` under `[[kv_namespaces]]`.

### 4. Configure the Router public key
Set `ROUTER_SIGNING_PUBLIC` in the Shard's `[vars]` to the Router operator's 32-byte Ed25519 public key (hex). The Router operator can obtain it from `scripts/generate.py`. The Shard needs this public key to verify Router-signed mailbox capabilities and routing tables. It does **not** need `SERVER_SECRET` or `ADMIN_SECRET`.

`ROUTER_SHARED_SECRET` is optional on a Shard; set it only when you want to protect `/health` with a bearer token. It is not the mailbox-capability trust mechanism.

### 5. Deploy and connect it to a Router
```bash
wrangler deploy
```
Add the resulting Shard URL to the Router's `SHARD_URLS` configuration, or configure `ROUTER_URL` and `SELF_URL` for PoW-gated self-registration (the Router must have `ROUTER_ADMIN_KV` for self-registration). For a complete client setup, follow the [peer-ID quick start](#quick-start-chat-by-peer-id-with-the-ntx-transport).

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
| Registered, but resolve still says "not confirmed to exist" | You registered on a different router (for example local vs deployed), or the router's `SERVER_SECRET` changed. Mailbox IDs are `HMAC(pubkey, SERVER_SECRET)`, so they differ per router. | Use one router URL everywhere; register again after any secret change. |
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
- A bare Shard can serve its component routes locally, but it does not implement the Router's `/register` or `/resolve` endpoints. Use the Router URL (or combined Worker URL) as `WORKER_URL` in the built-in client.

---

## API reference

The JSON API endpoints return JSON (the `OPTIONS` preflight returns 204 and unmatched paths return 404). CORS is intentionally open (`Access-Control-Allow-Origin: *`), so browser code on other origins can make cross-origin requests. There is no cookie/session authentication. Authentication is endpoint-specific, and `/read` uses a bearer `read_secret`; protect bearer credentials and use HTTPS on untrusted networks. Open CORS does not make bearer secrets safe to expose.

### Shard

#### `POST /create` (internal Router → Shard)
This is **not** the client registration endpoint. The Router calls it after validating the client's signed `POST /register` request. The Shard accepts only a Router-signed capability. In v2 the request includes `client_pubkey`, which the Shard stores with the mailbox; do not assume the Shard is blind to the mailbox owner's public key.

```jsonc
// Simplified v2 request body; the Router also supplies replica_shard_urls.
{
  "mailbox_id": "<HMAC-derived mailbox ID>",
  "read_secret_hash": "<64-char SHA-256 hex>",
  "cap_exp": 0,
  "cap_sig": "<Router Ed25519 signature>",
  "cap_version": 2,
  "client_pubkey": "<64-char owner public key>",
  "cap_nonce": "<capability nonce>"
}
```
```jsonc
// Internal Shard response
{ "mailbox_id": "<mailbox ID>", "expires_in": 31536000, "created": true }
```
The mailbox TTL is refreshed on creation/re-registration; this route is called by the Router, not directly by NexTalk clients.

#### `POST /send`
Deliver an opaque message envelope to the destination mailbox. The sender's Ed25519 signature binds the sender public key, destination mailbox ID, timestamp, and SHA-256 of the message; it does not sign the recipient public key directly (the destination is represented by `mailbox_id`).

```jsonc
// Request body
{
  "mailbox_id": "<destination mailbox ID>",
  "message": "<encrypted envelope as a string>",
  "sender": {
    "pubkey": "<sender's 64-char hex Ed25519 public key>",
    "timestamp": "<unix ms as a string>",
    "signature": "<signature over send:<senderPubkey>:<mailboxId>:<timestamp>:<sha256(message)>>"
  }
}
```
```jsonc
// Response
{ "success": true, "queued": 3 }
```

#### `GET /read?mailbox_id=&read_secret=&peek=&request_id=`
The caller presents the mailbox ID and its 32-byte bearer `read_secret`. By default this consumes the queued messages; pass `peek=1` to inspect without consuming. Treat `read_secret` like a password and send it only over HTTPS outside localhost/trusted development networks.

```jsonc
// Response
{ "messages": [ { "id": "...", "time": 173..., "message": "...", "senderPubkey": "..." } ], "count": 1, "createdAt": 173..., "consumed": true }
```

#### `GET /health`
Liveness + KV-reachability probe. If `ROUTER_SHARED_SECRET` is set, requires `Authorization: Bearer <secret>`; this is what the router uses to check a shard before routing to it.

### Router

| Endpoint | Purpose |
|---|---|
| `POST /register` | Client proves possession of an Ed25519 identity key (signature over `register:<pubkey>:<timestamp>`, ±30 s). Router derives `mailbox_id`, mints a `read_secret`, and creates the mailbox through a Router-signed `/create` capability. The v2 capability includes `client_pubkey`, which is forwarded to and stored by the Shard. The client must protect the returned `read_secret`. |
| `GET /resolve?pubkey=<64-hex>` | Where does this pubkey's mailbox live? No ownership proof needed: a pubkey is a public address. Returns `mailbox_id`, `shard_url`, replicas and era. If the router can't confirm the mailbox exists on any known era it still answers, but with a `note` saying so, which is what the NexTalk client reports as "not registered". |
| `GET /routing_table.json` | The signed routing table (shard list, version). |
| `GET /status` | Aggregate health of every configured shard. |

Shard self-registration and admin routes (`/server_hello`, `/pow_challenge`, `/register_shard`, `/rotate_shard_key`, `/admin/*`) are covered in [`router/router.js`](router/router.js)'s header.

---

## Security model

- **Encrypted payloads, visible metadata.** The relay does not decrypt E2E message contents, but it stores mailbox IDs, timestamps, message envelopes, and sender public keys. For v2 registrations the Shard also receives and stores the mailbox owner's `client_pubkey`; the Shard is therefore not blind to mailbox ownership. The Router holds `SERVER_SECRET` and derives the mailbox ID as `HMAC-SHA256(pubkey, SERVER_SECRET)`. Neither component needs the user's identity private key.
- **Endpoint-specific authentication.** Client `/register` requests are signed with the owner's Ed25519 key. `/create` is an internal Router-to-Shard operation authorised by a Router-signed capability. `/send` is signed by the sender's Ed25519 key and binds the destination mailbox ID, timestamp, and message hash. `/read` is authorised by possession of the mailbox's `read_secret` bearer; it is not an owner-key signature.
- **Replay protection is not global.** Shard `/send` requests use a KV replay key derived from the sender public key, timestamp, and signature. Router `/register` currently checks the ±30-second timestamp window but does not persist a consumed-request/replay key. Replaying a captured, still-valid `/register` request mints a new `read_secret` and replaces the Shard's stored hash, so the replaying party can take over mailbox reads. Treat this as a security limitation until the registration flow is made replay-safe.
- **TLS protects bearer credentials.** `/read` sends `read_secret` as a query parameter and `/register` returns it in the response. Signatures provide authenticity/integrity, not confidentiality. Use HTTPS on untrusted networks; plain HTTP is only appropriate for localhost or a trusted isolated test network.
- **Burn-after-read.** Reading consumes queued messages by default; `peek=1` is non-consuming.
- **Two-tier, TTL-bounded storage.** Unread message backlogs expire after `TTL_SECONDS` (default 14 days). Mailbox records have a separate `MAILBOX_TTL_SECONDS` (default 365 days), which slides on `/create`, `/send`, and `/read`; an inactive mailbox expires after this longer period.
- **Rate limits.** Sends are rate-limited per sender, destination mailbox, and IP; read and create paths also have IP-based limits.
- **Router-to-Shard trust.** The Router authorises mailbox creation and signs routing information; Shards verify those signatures with `ROUTER_SIGNING_PUBLIC`. `ROUTER_SHARED_SECRET` is optional and is used to gate health/admin endpoints, not as the primary mailbox-capability trust mechanism.

The relay is a transport and storage service, not a security boundary for message contents. End-to-end encryption is provided by the NexTalk client. The service still exposes metadata and bearer credentials must be protected.

---

## Scaling to multiple shards

If one KV namespace and one Worker isn't enough, add more shards behind the router:

1. Deploy additional `shard/` Workers (each with its own KV namespace, optionally in different Cloudflare accounts).
2. In each Shard's `wrangler.toml`, set `SELF_URL` to that Shard's public URL. Set `ROUTER_URL` as well only when using PoW-gated self-registration; this requires `ROUTER_ADMIN_KV` on the Router.
3. In the Router's `wrangler.toml`, set `SHARD_URLS` to the ordered shard URL list (or use the Router's dynamic registered-shard configuration). The Router's `SHARD_URLS` list is not a Shard setting.
4. `ROUTER_SHARED_SECRET` is optional. Configure the same value on Router and Shards only when you want to protect health/admin endpoints with a bearer token; normal mailbox-capability verification uses Ed25519 Router signatures.

**Growing the cluster later:** `SHARD_URLS` is append-only. Never reorder or remove existing entries, only add new ones at the end. Set `PRIOR_SHARD_COUNTS` on the router so it can still find mailboxes created under the old shard count (see the rationale in [`router.js`](router/router.js)'s file header). If you forget, existing users show up as "not registered" until they register again. This fallback becomes irrelevant once every pre-resize mailbox record has expired under `MAILBOX_TTL_SECONDS` (default 365 days, sliding); the shorter `TTL_SECONDS` controls message backlogs, not mailbox-record lifetime.

---

## Configuration reference

### Shard settings

Set these in `shard/wrangler.toml` (the example lists defaults for tunable values):

| Variable | Default | Description |
|---|---|---|
| `ROUTER_SIGNING_PUBLIC` | required | Router's 32-byte Ed25519 public key (hex); verifies Router-signed capabilities and routing tables |
| `MAX_MESSAGES` | `50` | Maximum queued messages per mailbox |
| `MAX_MSG_BYTES` | `32768` | Maximum message-body size in bytes |
| `TTL_SECONDS` | `1209600` (14 days) | Unread message-backlog TTL; does not delete the mailbox record |
| `MAILBOX_TTL_SECONDS` | `31536000` (365 days) | Sliding mailbox-record TTL; refreshed on `/create`, `/send`, and `/read` |
| `MAX_CLOCK_SKEW` | `30000` (30 s) | Allowed timestamp drift for signed sends |
| `MAX_SENDS_PER_SENDER` | `30` | Sends per 60 s, keyed by sender identity |
| `MAX_SENDS_PER_TARGET` | `60` | Sends per 60 s, keyed by destination mailbox |
| `MAX_SENDS_PER_IP` | `120` | Sends per 60 s, keyed by IP |
| `MAX_CREATES_PER_IP` | `20` | Creates per 60 s, keyed by IP |
| `MAX_REPLICATES_PER_ORIGIN` | `200` | Replicate requests per origin shard per 60 s |
| `SELF_URL` | unset | This Shard's public URL; used for self-registration and identifying itself in replication |
| `ROUTER_URL` | unset | Router URL; enables PoW-gated self-registration with `SELF_URL` |

### Router settings

Set topology and version variables in `router/wrangler.toml` (or in `ROUTER_ADMIN_KV` when using dynamic configuration):

| Variable | Purpose |
|---|---|
| `SHARD_URLS` | Ordered shard ring; append-only |
| `PRIOR_SHARD_COUNTS` | Historical shard counts for resolving mailboxes after a resize |
| `REPLICATION_FACTOR` | Number of shards assigned to each mailbox |
| `ROUTING_TABLE_VERSION` | Increment when topology changes; the Router pushes updated signed tables on its configured cron or via `/admin/push_routing_table` |
| `SHARD_POW_DIFFICULTY_BITS`, `MAX_REGISTERED_SHARDS` | PoW difficulty and cap for shard self-registration |

### Secrets and KV bindings

| Name | Required on | Purpose |
|---|---|---|
| `SERVER_SECRET` | Router (and `combined/`) | HMAC key for deriving mailbox IDs. Rotating it changes all derived mailbox IDs. |
| `ROUTER_SIGNING_KEY` | Router (and `combined/`) | Ed25519 private key (PKCS8 base64) used to sign capabilities and routing tables |
| `ROUTER_SIGNING_PUBLIC` | Router, Shard, and `combined/` | Public half used to verify Router signatures and identify the Router; configure as a `[vars]` value, not a secret |
| `ROUTER_SHARED_SECRET` | optional on Router and Shards | Optional bearer guard for health/admin endpoints; not required for normal capability verification |
| `MAILBOX_KV` | Shard and `combined/` | Required KV namespace for mailbox storage |
| `ROUTER_ADMIN_KV` | optional on Router and `combined/` | Enables dynamic topology/configuration, PoW-gated Shard self-registration, and registered-shard management; static `SHARD_URLS` can be used without it |

Do not set `SERVER_SECRET` or `ADMIN_SECRET` on a standalone Shard. This codebase does not require an `ADMIN_SECRET` for the current Shard or Router implementations.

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
│   │   └── package.sh / package.ps1   # Build nextalk-relay.ntx
│   ├── build-wasm.mjs         # Build every browser package -> transports/dist (Node only)
│   ├── tools/                 # .ntx packer, manifest validator, WASM ABI v1 verifier
│   └── test/                  # Offline tests for the browser packages
├── scripts/
│   ├── generate.py            # Generate all Router secrets (SERVER_SECRET, signing keypair)
│   ├── generate.html          # Browser-based version of the same generator
│   └── solve.py               # Solve the PoW challenge locally for shard self-registration
├── docs/
│   └── RELEASING.md           # How to cut a release
└── .github/
    ├── workflows/
    │   ├── ci.yml             # Syntax check + wrangler dry-run on push/PR
    │   ├── wasm-extension.yml # Build + verify the browser (.wasm) extension
    │   └── release.yml        # Button-triggered release with auto-generated changelog
    ├── CONTRIBUTING.md
    ├── SECURITY.md
    └── PULL_REQUEST_TEMPLATE.md
```

---

## Releasing

Releases are cut with one button; see [`docs/RELEASING.md`](docs/RELEASING.md). Each immutable release contains the tagged Worker source revision plus six cross-platform `.ntx` courier transport bundles, the browser (`.wasm`) extension bundle, and a SHA-256 checksum file covering all seven. The release notes are generated automatically from the commits included in the release.

## Interop with the NexTalk transport runtime

NexTalk clients reach this relay in two ways, and both flow through the same shared dispatch (`internal/dispatch`) as every external transport, so an offer, answer or message behaves identically no matter which transport carried it:

- the built-in **`worker`** transport (`WORKER_URL`): uses the Router for `/register` and `/resolve`, then talks directly to the selected Shards for message send/receive;
- the installable **`nextalk-relay`** transport (`.ntx`): talks to the router and shards ([quick start](#quick-start-chat-by-peer-id-with-the-ntx-transport)). It is message-only and uses the same pattern as FileRelay's `transports/filerelay/`.

This relay stays the JSON API above. The binary-first [FileRelay](https://github.com/erfanheydarzade/NexTalk-FileRelay) is a separate transport with its own repo, wire protocol and runnable server (`filerelayd`). You can run both side by side during migration (`nextalk worker listen` for this relay, `nextalk transport poll filerelay` for FileRelay), with history shared per identity.

The bridge signs with its own courier/scoped keys (never your identity key) and hands NexTalk deterministic 16-byte mailbox aliases for the relay's 32-byte mailbox IDs. See [`transports/nextalk-relay/README.md`](transports/nextalk-relay/README.md) for the trust model, aliasing and the two-user scenario.

---

## Status

Research-grade relay backend, developed alongside NexTalk. Not independently security-audited. Review [`shard/worker.js`](shard/worker.js) and [`router/router.js`](router/router.js) yourself before relying on this for anything sensitive. Portions of this codebase were developed with AI assistance.

Found a security issue? See [`.github/SECURITY.md`](.github/SECURITY.md) and please report privately, not as a public issue.

## License

Apache License 2.0. See [LICENSE](LICENSE).