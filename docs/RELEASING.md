# Releasing NexTalk-Relay

NexTalk-Relay releases are immutable GitHub Releases built from a commit on `main`. Each release contains:

- the tagged source revision used to deploy the Cloudflare Workers;
- six installable NexTalk courier transport `.ntx` bundles (native, one per platform);
- one browser (WebAssembly) `.ntx` bundle of the extension;
- `nextalk-relay_checksums.txt`, covering all seven `.ntx` files;
- GitHub's release attestation, created automatically when immutable release publication completes.

The release workflow is the only supported way to create a release tag.

## Release workflow

1. Make sure `main` contains exactly the code you want to ship.
2. Go to **Actions → Release → Run workflow**.
3. Enter a new version such as `v0.2.0` or `v0.2.0-rc.1`.
4. Select **Mark this as a pre-release** only for a pre-release.
5. Run the workflow.

The workflow performs these gates before publication:

1. validates that the release is being cut from `main`;
2. checks all three Worker entry points with Node syntax validation;
3. performs Wrangler dry-run deployment checks for `shard`, `router`, and `combined`;
4. verifies the Go transport module with `gofmt`, `go vet`, and tests, and tests the browser (`.wasm`) extension build;
5. creates or reuses a **draft** GitHub Release for the exact `main` commit;
6. verifies that the release tag points to that exact commit;
7. cross-compiles and packages six `.ntx` transport bundles, and builds the browser bundle (Node only, no Go) stamped with the release version;
8. verifies every bundle, including its manifest, entry binary, ZIP structure, and SHA-256 checksum;
9. creates a signed artifact attestation for all seven transport bundles;
10. uploads the exact expected asset set to the draft;
11. verifies the draft asset inventory;
12. publishes the release;
13. verifies that the published release is immutable.

GitHub recommends creating immutable releases as drafts, attaching all assets, and publishing only after the asset set is complete.

## Easy-install descriptor

Each release also publishes `extension.json` and `extension.json.sig`, the
signed install descriptor behind `nextalk transport install nextalk-relay`.
The release workflow builds it from the finished `.ntx` bundles (so it can
never describe a package it did not build) and signs it with the
`NTXREG_SIGNING_KEY` repository secret.

To enable it:

1. `nextalk registry keygen nextalk --out ~/keys` (keep the private key offline).
2. Put the base64 private key in the `NTXREG_SIGNING_KEY` repository secret.
3. Put the base64 **public** key in `registry/publishers.json` and commit it.
4. Cut a release. The workflow refuses to publish a descriptor that does not
   verify against the public key in `registry/publishers.json`.

Until the secret exists the workflow skips the descriptor with a warning and
the release is otherwise unchanged.

## Release assets

Every release contains exactly eight transport-related assets:

```text
nextalk-relay_<version>_linux_amd64.ntx
nextalk-relay_<version>_linux_arm64.ntx
nextalk-relay_<version>_linux_armv7.ntx
nextalk-relay_<version>_darwin_amd64.ntx
nextalk-relay_<version>_darwin_arm64.ntx
nextalk-relay_<version>_windows_amd64.ntx
nextalk-relay-wasm_<version>_browser.ntx
nextalk-relay_checksums.txt
```

Each native `.ntx` bundle contains exactly `manifest.json` and the platform entry binary. The browser bundle contains exactly `manifest.json` and `nextalk-relay.wasm`; it is an in-tab loopback queue (WASM transport ABI v1 has no network), so it is a complement to, not a replacement for, the native bundles.

The release workflow rewrites the manifest version inside the generated bundle to match the GitHub release version. It does not modify the repository's source manifest.

The checksum file is generated from the final seven `.ntx` files and is checked again with `sha256sum -c` before upload.

## Why tags are not pushed manually

Do **not** run:

```bash
git tag -a v0.2.0 -m "Release v0.2.0"
git push origin v0.2.0
```

The release workflow creates the tag through `gh release create` while the release is still a draft. This avoids direct tag creation from the workflow and keeps the tag and release lifecycle together.

When immutable releases are enabled, a published release locks its tag and assets. Even after deleting that immutable release, the same tag name cannot be reused. Choose a new version instead.

## Re-running a release

Re-running the workflow for a version is supported while that release remains a draft.

The workflow will:

- reuse an existing draft release;
- refuse to modify a published or immutable release;
- refuse to use a tag that points to a different commit;
- replace matching draft assets with the freshly verified bundles.

Once the release has been published and becomes immutable, do not reuse its version number. Pick the next semantic version instead.

## Versioning policy

NexTalk-Relay follows Semantic Versioning from the API/operator perspective:

- **Patch** (`v1.2.x`): bug fixes and internal changes with no incompatible API or configuration changes.
- **Minor** (`v1.x.0`): new endpoints, new optional configuration, and other backward-compatible functionality.
- **Major** (`vX.0.0`): breaking API, wire-format, or required-configuration changes.

## Deploying a released Worker

The Worker code is released as the exact tagged source revision. Deployment remains a Cloudflare operation, not a release-asset upload.

```bash
git checkout v0.2.0

cd shard
cp wrangler.toml.example wrangler.toml
# fill in the production values
wrangler deploy
```

Repeat for `router/` when operating a multi-shard deployment. For a single Worker deployment, deploy `combined/` instead.

Never commit real `wrangler.toml` files, Cloudflare credentials, or worker secrets.

## Manual transport packaging

The transport can still be packaged locally for development:

### Linux / macOS

```bash
cd transports/nextalk-relay
./package.sh
```

### Windows

```powershell
cd transports/nextalk-relay
.\package.ps1
```

Those helper scripts create a native development `nextalk-relay.ntx`. The release workflow is separate and cross-compiles the six published variants so that a release is independent of the machine that started it.

## Conventional Commits

Release notes are generated by GitHub from the commits included in the tagged release. Use Conventional Commit messages consistently:

| Prefix | Meaning |
|---|---|
| `feat:` | New functionality |
| `fix:` | Bug fix |
| `docs:` | Documentation |
| `refactor:` | Internal restructuring |
| `perf:` | Performance |
| `test:` | Tests |
| `build:` | Build/tooling |
| `ci:` | CI-only changes |
| `chore:` | Maintenance |

Do not put secrets, production credentials, or generated deployment state in release commits.
