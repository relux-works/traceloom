<!-- spec-sync: key=SPEC-008 type=spec state=accepted rev_no=1 rev_id=rev_7ddaebhoc2pnqxag75vslc7lra -->

> **Key:** `SPEC-008` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r1` (`rev_7ddaebhoc2pnqxag75vslc7lra`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md), [SPEC-003](./SPEC-003.md)
> **Supports:** [CONF-008](./CONF-008.md)

# SPEC-008: CLI Identity Administration, Native Local Keystore Login & Curator Telemetry Attachment Provider

## 1. Scope & Non-Goals
This specification defines Stage-2 operator and agent CLI contracts for `traceloom`: (1) `traceloom admin sso` identity and invite management subcommands, (2) native `~/.seallink-sso/keys/<hex>.json` custody-verified agent login in `traceloom auth login`, and (3) `traceloom attach-provider` implementing the `attachment-provider/v1` wire protocol for `slot = "telemetry"`.

**Non-Goals:** Creating or mutating role presets via CLI, modifying or signing offline invite tokens inside `traceloom` (signing stays in the identity CLI), storing private keys in `traceloom`'s session cache, or exposing secret environment variables through `attach-provider`.

## 2. Terminology & Normative Rules
The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals.

1. **`TL-CLI-001` (`traceloom admin sso` Subcommands & Secret Separation):**
   - Global `--token` (`TRACELOOM_TOKEN`) MUST remain reserved strictly for the caller's session bearer token.
   - `traceloom admin sso approve`: sends `POST /v1/sso/approve` (`--name`/`--sub`, optional `--role`, optional paired `--product` + `--level`).
   - `traceloom admin sso invite`: exposes mutually exclusive subcommands `create` (`POST /v1/sso/invites` unsigned draft with `--product`, `--level`, optional `--role`, `--target`, `--ttl`), `register --invite-token-stdin` (`POST /v1/sso/invites` reading trimmed signed invite token from stdin capped at `16 KiB` into `Zeroizing<String>`), and `list` (`GET /v1/sso/invites[?project_id=...]`).
   - `traceloom admin sso grants`: exposes `list` (default when subcommand omitted; `GET /v1/sso/identities[?role=...]`, optional client filter `--name`/`--product`), `set` (`POST /v1/sso/approve` with `--name`/`--sub`, `--product`, `--level`), and `revoke` (`POST /v1/sso/revoke` with `--name`/`--sub` and required `--product`).
   - `traceloom admin sso revoke`: sends `POST /v1/sso/revoke` (`--name`/`--sub`, optional `--product`) OR `POST /v1/sso/invites/revoke` (`--jti <jti>`, mutually exclusive with `--name`/`--sub`/`--product`).
   - Every `admin sso` command MUST scrub both session bearer tokens and any invite tokens from all output and error paths and support `--format json|compact`.
2. **`TL-CLI-002` (Native Local Keystore Discovery, Single-Descriptor Custody & Fail-Closed Fallback):**
   - `traceloom auth login` resolution order: explicit `--key-file` > explicit `--signer-url` > native keystore (`--seallink-home` / `SEALLINK_SSO_HOME` / implicit `$HOME/.seallink-sso`) > default local Touch ID signer ONLY after verified `ENOENT` in the implicit default location.
   - `--key-file` conflicts with `--signer-url`, `--seallink-home`, `--key-label`, `--key-alg`; `--signer-url` conflicts with `--seallink-home`, `--key-label`, `--key-alg`; `--key-label` conflicts with `--key-alg`.
   - Native keystore loading MUST verify `home` and `home/keys` via `O_NOFOLLOW | O_DIRECTORY` owned by effective UID with exact mode `0o700`, and MUST read `<hex(name)>.json` ONCE from a single `openat` descriptor (`O_NOFOLLOW`, regular file, `nlink == 1`, owned by effective UID, exact mode `0o600`, `<= 256 KiB` into `Zeroizing<Vec<u8>>`) with duplicate-JSON-key rejection and `name`/`network` verification.
   - Selection operates on those exact descriptor-pinned bytes (zero TOCTOU reopen): explicit `--key-label` or `--key-alg` requires exactly 1 matching `auth_keys` entry; omitted selector requires `auth_keys.len() == 1` across all supported classical and PQ algorithms, else fails closed with `LOCAL_KEY_SELECTOR_REQUIRED`.
   - Every secret byte buffer MUST be zeroized on drop, algorithm policy enforced, and derived public key checked against stored `public_key_hex`.
   - Any explicit native flag (`--seallink-home`, `SEALLINK_SSO_HOME`, `--key-label`, `--key-alg`), symlink, wrong mode/owner, corrupt JSON, policy refusal, or multi-key ambiguity MUST fail terminally and MUST NEVER fall back to the local signer.
3. **`TL-CLI-003` (Curator `attachment-provider/v1` `slot=telemetry` Contract):**
   - `traceloom attach-provider` MUST dispatch independently BEFORE normal CLI `ApiClient::new` or global `TRACELOOM_TOKEN` parsing (credential-independent CLI parsing).
   - Stdin request (`AttachmentRequest`, `#[serde(deny_unknown_fields)]`, `<= 65_536` B): exact 8 fields (`protocol`, `op`, `slot`, `seat`, `profile`, `workspace`, `session_dir`, `params`). Malformed or `> 65_536` B stdin exits non-zero (`2`) with fixed static error JSON on stderr.
   - Valid JSON request MUST exit `0` with a closed 7-field `AttachmentResponse` (`protocol: "attachment-provider/v1"`, `provider: "traceloom"`, `status: "ok"|"degraded"|"unavailable"`, `env`, `warnings`, `error`, `ingress: false`), serialized with trailing `
` strictly `<= 65_536` B. Every `"unavailable"` response MUST set non-empty fixed static `error.code` and `error.message` without reflecting untrusted stdin, URLs, paths, or HTTP response bodies.
   - Validation: `protocol == "attachment-provider/v1"`, `slot == "telemetry"`, `op in ["check", "prepare"]`, non-empty control-free `seat`, `params` restricted to `{"url", "product", "session_dir"}` (`<= 16` entries, values `<= 512` B, zero ASCII control chars).
   - Exported environment (`status == "ok"` only; `env: {}` on `"unavailable"`):
     * `TRACELOOM_URL`: resolved from `params.url` > explicit CLI `--url` > default `http://127.0.0.1:9115`; validated via HTTPS or loopback HTTP, origin-only (empty or `/` path, no userinfo/query/fragment), canonical `scheme://host[:port]`, zero credential markers.
     * `TRACELOOM_PRODUCT`: optional (`params.product` > explicit CLI `--product`), validated via `validate_product_id` and rejected if containing credential markers.
     * `TRACELOOM_SESSION_DIR`: optional (`params.session_dir` > `req.session_dir + "/traceloom"`), absolute path, no `..`, no control/NUL, `<= 512` B, zero credential markers. Existing private seat/leaf directory MUST be non-symlink, directory, owned by effective UID, mode `0o700` (OS system ancestors such as `/Users`, `/home`, `/var`, `/tmp` are NOT required to be user-owned `0700`). `op == "check"` MUST perform zero filesystem mutations and NEVER read or lock `sessions.json`. `op == "prepare"` verifies private custody and creates the `0700` `traceloom` leaf only under a verified owned `0700` seat directory.
   - Bounded healthcheck: single `85 ms` total deadline covering setup, `GET <url>/healthz` (`no_proxy`, redirects disabled, `<= 4 KiB` body cap), and exact JSON `{"status":"ok"}` verification. Collector failure/timeout returns exit `0` with `status: "unavailable"`, `env: {}`, `error.code: "collector_unreachable"`.
   - Host allowlist documentation MUST specify `allowed_env_keys = ["TRACELOOM_URL", "TRACELOOM_PRODUCT", "TRACELOOM_SESSION_DIR"]`.

## 3. State Machine & Data Model
`traceloom auth login`: `CLI Args -> Explicit Key File | Explicit Signer | Native Keystore (Single-Descriptor O_NOFOLLOW Read -> Unique AuthKey -> Sign Challenge -> Verify -> 0600 Session Cache) | (Verified ENOENT in Implicit Default Only -> Default Local Signer)`.
`traceloom attach-provider`: `Stdin (<=65536B) -> Closed Request Parse -> Field/Custody Validation -> 85ms /healthz Probe -> Closed 7-Field Response (<=65536B incl. 
, exit 0)`.

## 4. Closed Contract & Refusal Codes
- `traceloom auth login`: `INVALID_KEY_FILE` (exit 2), `LOCAL_KEY_NOT_FOUND` (exit 2), `LOCAL_KEY_SELECTOR_REQUIRED` (exit 2), `INVALID_IDENTITY` (exit 2), `SEALLINK_AUTH` (exit 3/1).
- `traceloom attach-provider`: exit `2` on invalid/oversized stdin; exit `0` with `status: "ok"` or `status: "unavailable"` (`invalid_request`, `unsupported_slot`, `invalid_url`, `invalid_product`, `custody_failed`, `collector_unreachable`).

## 5. Honest Threat Model
- **TOCTOU / symlink / permission attacks on `~/.seallink-sso/keys/`:** Mitigated by `O_NOFOLLOW` descriptor chain (`0700`/`0700`/`0600`, `nlink == 1`, `euid`), single-read parse + verify, and fail-closed refusal without signer fallback.
- **Secret exfiltration through Curator attachment env or diagnostics:** Mitigated by credential-independent CLI parsing (never loading `TRACELOOM_TOKEN`), closed 3-key env allowlist, universal credential-marker rejection, fixed static diagnostics, and never touching `sessions.json`.
- **Seat startup stall from hung collector:** Mitigated by single `85 ms` wall-clock deadline (`< 100 ms`), direct loopback TCP health probe, `no_proxy`, disabled redirects, and `4 KiB` body cap.

## 6. Conformance Matrix
| Vector Group (`CONF-008`) | Requirement | Expected Verification |
|---|---|---|
| `attach_request_cases` | `TL-CLI-003` | Valid `check`/`prepare`, wrong protocol/slot/op, unknown params, credential-bearing URL/product/path, 65535/65536/65537-byte boundary framing |
| `native_keystore_cases` | `TL-CLI-002` | Unique key across classical/PQ algs, explicit `--key-label`/`--key-alg`, multi-key `LOCAL_KEY_SELECTOR_REQUIRED`, symlink/0644/wrong-network fail-closed, verified-absence fallback |
| `admin_sso_cases` | `TL-CLI-001` | `approve`, `invite create/register/list`, `grants list/set/revoke`, `revoke` identity/scope/jti, session+invite token scrubbing |
