# line-protocol-go

A documented, from-scratch **Go framework and protocol reference for the LINE
messaging app** (Thrift Compact over LEGY, TokenV3 auth, E2EE v2), built from
static analysis + dynamic Frida capture of LINE **26.11.0**
(`jp.naver.line.android`). For interoperability and security research.

> 中文說明:[README.zh-TW.md](README.zh-TW.md)

> This is the **public** repository. It contains **no** LINE binaries, **no**
> live account tokens, and **no** personal data — only protocol documentation,
> sanitized traces, and original code. Raw captures and the un-sanitized lab
> notes live in a separate **private** repository (see **Related** below).

## What's here

| Path | Contents |
|---|---|
| `docs/LINE-protocol.md` | Full protocol writeup (English): transport (Thrift Compact 0x82 over LEGY), login (TokenV3), send/receive, friend-add, E2EE v2 — with exact Thrift structs & field IDs. A **FAQ** (§6) covers auth modes, token acquisition & root, and device binding. |
| `docs/LINE-protocol.zh-TW.md` | 繁體中文版 of the same document. |
| `goclient/` | Go module (`github.com/jesse/lineclient`): Thrift Compact structs, the E2EE v2 crypto, a gated HTTP transport scaffold, and offline validation harnesses. |
| `traffic-samples/` | **Sanitized** plaintext Thrift traces (all ids/tokens/PII redacted to placeholders). |
| `tools/frida-hooks/` | The Frida tap used to capture plaintext (`thrift-tap.js` hooks `org.apache.thrift.o.b/a`; `run-tap.py` drives it). `thrift-fields.sh` dumps a struct's field IDs from decompiled sources. |
| `apk-info/APK-INFO.md` | APK version, split SHA-256s, native-lib map, and how to obtain it yourself. **The APK binary is intentionally not included** (copyright). |
| `ROADMAP.md` | Plan to fill all gaps (code + docs), risk-ordered. 中文:`ROADMAP.zh-TW.md`. |

## Protocol in one paragraph

LINE speaks **Apache Thrift, Compact Protocol (id `0x82`)** over the **LEGY**
transport (`com.linecorp.legy`, HTTPS with a forked, cert-pinned BoringSSL
`libssl3line`). Endpoints: `/S4` (TalkService), `/C5` (compact sendMessage),
`/ECA5` (E2EE), `/P4` (70-min long-poll for receive), `/api/v4p/rs` (auth).
Auth header is `X-Line-Access` (TokenV3 JWT access token). Current login is
session-based: `openSession → authSessionId → lookupAvailableEap → phone PIN /
social → registerPrimaryUsingPhoneWithTokenV3`. 1-on-1 chats are **E2EE by
default** (X25519 ECDH + AES-256-GCM; plaintext rides in `Message.chunks`, not
`Message.text`).

## Go client

```bash
cd goclient
go build ./...
go test ./line/
go run ./cmd/offline-validate   # Message/sendMessage/sync Compact round-trips
go run ./cmd/validate-ext       # friend-add structs + E2EE v2 crypto round-trip
```

- `line/structs.go` — Message, sendMessage, Sync/Operation, Login/RSAKey.
- `line/friends.go` — `findContactBySearchIdOrTicketV3` (union: searchId | ticket), `addFriendByMid`, `findContactByPhoneV3`, `UserTicket`.
- `line/e2ee.go` — E2EE v2: `EncryptE2EEMessage` / `DecryptE2EEMessage` (X25519 + AES-GCM, AAD = `to‖from‖keyIds‖version‖contentType`, verified against the app's own `h68/m.java` decryptor).
- `line/transport.go` — HTTP transport **scaffold, deliberately not wired** (returns `ErrTransportNotWired`); real-server calls are a separate, operator-gated step.

The Compact wire format matches the app byte-for-byte (same `apache/thrift`
TCompactProtocol + the field IDs lifted from the decompiled structs).

### Auth modes (what is actually implemented) — see `docs/LINE-protocol.md` §6

| Mode | Status |
|---|---|
| Token reuse (present an issued access token) | ✅ validated end-to-end |
| Secondary-device login (QR) | ⚠️ structs only, flow not wired |
| Primary login / account transfer | 📄 documented only (logs out other devices) |

Obtaining a token to reuse effectively requires **root** (Frida on a running
LINE, or reading app-private storage); the root-free alternative is minting a
fresh token via your own phone registration. `did` is a claim inside the JWT
access token (no extra root needed). Full details and account-safety notes in §6.4.

## Related

- **Private lab repository** (`line-protocol-lab`): raw captures, un-sanitized
  notes, the APK binary, and the dynamic-analysis working set.
  Private repo: https://github.com/c-ue/line-protocol-lab (access on request).

## Legal & ethics

- This is independent reverse engineering for **interoperability and security
  research**. It does not include, redistribute, or derive from LINE's source
  code or binaries. Obtain the APK yourself from a device you control.
- Running a non-official client against LINE's servers may violate LINE's Terms
  of Service and can get an account banned. Do your own testing only with
  **disposable accounts you own**, never anyone else's.
- All captured traces here are from a throwaway account and are sanitized;
  do not commit real tokens, mids, phone numbers, or other people's data.
- "LINE" is a trademark of LY Corporation. This project is not affiliated with
  or endorsed by LY Corporation / LINE.

## Target version

LINE **26.11.0** (versionCode 261100124), arm64-v8a. Thrift field IDs and
endpoint paths drift between versions — re-extract with `tools/thrift-fields.sh`
against the matching decompiled build.
