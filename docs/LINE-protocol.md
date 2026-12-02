# LINE Android Protocol Analysis — Login/Logout + Send/Receive

> Target version: **LINE 26.11.0** (`jp.naver.line.android`, versionCode 261100124), arm64
> Source: base.apk + arm64 split pulled from AVD `line`, static decompilation (jadx 1.5.5 + REA/Ghidra/Hopper)
> Analysis date: 2026-12-02. Zero account contact (pure offline APK analysis).
>
> 中文版:[LINE-protocol.zh-TW.md](LINE-protocol.zh-TW.md)

---

## 0. Architecture overview

```
 Go/App  ──Thrift(Compact 0x82)──►  LEGY transport (HTTPS/HTTP2)  ──►  LINE gateway
                                     headers: X-Line-Access, etc.
```

Three layers:
1. **Application layer = Apache Thrift**, **Compact Protocol** (protocol id `0x82`, zigzag varint).
   - Confirmation points: `hh8/b.java` extends `hh8/g` (TProtocol base); `N((byte)-126)` writes 0x82; `A(int)` writes zigzag `(i>>31)^(i<<1)`; line 463 `"Expected protocol id 0x82"`.
   - The Thrift runtime is obfuscated to `org.apache.thrift.*` (single letters) + `hh8.*`.
   - Struct field names are fully preserved (in `TField`/metadata): `new hh8.c("name",(byte)type,id)`.
2. **Transport layer = LEGY** (`com.linecorp.legy`, LINE Event GateWaY). Custom long-lived connection / long-poll; endpoint paths resolved dynamically (`com_linecorp_legy_conn_info.json`). Runs over a modified TLS (`libcrypto3line.so`/`libssl3line.so`, with cert pinning).
3. **native**: `liblegy.so` (transport framework), `libcrypto3line/libssl3line` (TLS + pinning). E2EE key exchange is in the Java layer (Curve25519).

### Thrift type bytes (Compact)
`2=BOOL 3=BYTE 4=DOUBLE 6=I16 8=I32 10=I64 11=STRING/BINARY 12=STRUCT 13=MAP 14=SET 15=LIST`

### Endpoints (`o40/a.java` enum, path + timeout ms)
| Name | path | Purpose |
|---|---|---|
| NORMAL | `/S4` | TalkService main synchronous calls (sendMessage, sync, etc.) |
| COMPACT_MESSAGE | `/C5` | sendMessage (LINE custom compact framing) |
| COMPACT_PLAIN_MESSAGE | `/CA5` | plaintext compact message |
| EE_MESSAGE | `/ECA5` | E2EE encrypted message |
| LONG_POLLING | `/P4` | receive long-poll (timeout 4,200,000ms ≈ 70min) |
| NORMAL_POLLING | `/NP4` | normal polling |
| CANCEL_LONGPOLLING | `/CP4` | cancel long-poll |
| TYPING | `/TS` | typing indicator |
| CONN_INFO | `/R2` | connection info |
| SQUARE | `/SQ1` | OpenChat (separate SquareService) |
| (auth) | `/api/v4p/rs` | AuthService login/registration session |

### Transport HTTP headers
| header | Meaning |
|---|---|
| `X-Line-Access` / `X-Line-AccessToken` | authToken (obtained after login) |
| `X-Line-Application` | app type/version/platform string, e.g. `ANDROID\t26.11.0\tAndroid OS\t15` |
| `x-lal` | accept-language, e.g. `zh-Hant_TW` |
| `X-LCS` | LEGY client public-key handshake |
| `X-LHM` | HTTP method hint |
| `X-LPV` | LEGY protocol version |
| `X-Line-Mid` / `X-Line-UserId` | user mid |
| `X-Line-Channel-AccessToken` | channel token (LIFF, etc.) |

---

## 1. Login

### 1.1 Service and endpoint
- Service: **AuthService** (client repo: `dv4/a.java` = `AuthServiceRepository`, secondary-device login).
- Endpoint: `/api/v4p/rs` (`cv4/k0.java`).
- Methods: `loginZ(LoginRequest)` → `LoginResult` (secondary device email/password); QR goes through `createSession`/`checkQrCodeVerified`/`verifyQrcodeWithE2EE`/`confirmE2EELogin`.
- LoginType enum (`cb8/kd.java`): `ID_CREDENTIAL(0)`, `QRCODE(1)`, `EE(2)`.

### 1.2 Thrift structs

**RSAKey** (returned by `getRSAKeyInfo(provider)`, `cb8/ef.java`)
```thrift
struct RSAKey {
  1: string keynm       // key identifier, carried into subsequent requests
  2: string nvalue       // RSA modulus (hex)
  3: string evalue       // RSA exponent (hex)
  4: string sessionKey   // session key for this login, folded into the credential plaintext
}
```

**LoginRequest** (`cb8/hd.java`, sent to loginZ)
```thrift
struct LoginRequest {
  1:  i32    type            // LoginType: ID_CREDENTIAL=0 / QRCODE=1 / EE=2
  2:  i32    identityProvider // LINE=1, NAVER_KR=2, ...
  3:  string identifier       // email/account
  4:  string password         // RSA-encrypted credential (see 1.3)
  5:  bool   keepLoggedIn
  6:  string accessLocation   // IP/location, may be null
  7:  string systemName       // device name (Build.MODEL)
  8:  string certificate      // bound-device certificate (skips PIN if present)
  9:  string verifier         // verifier obtained after PIN verification
  10: string secret           // E2EE: local Curve25519 public key (base64)
  11: i32    e2eeVersion       // E2EE version (currently 1)
  12: string modelName        // Build.MODEL
}
```
> Assembly logic in `dv4/a.java` `c()`: field4 = RSA-encrypted credential, field10 secret = E2EE public key.

**LoginResult** (`cb8/id.java`, returned by loginZ)
```thrift
struct LoginResult {
  1:  string authToken           // success → X-Line-Access for all later requests
  2:  string certificate         // device certificate, store it to skip PIN next time
  3:  string verifier            // returned when device confirmation is required, paired with the PIN flow
  4:  string pinCode             // displayed locally, primary device must enter it
  5:  i32    type                // LoginResultType: SUCCESS / REQUIRE_DEVICE_CONFIRM / REQUIRE_QRCODE ...
  6:  i64    lastPrimaryBindTime
  7:  string displayMessage
  8:  struct sessionForSMSConfirm
  9:  struct tokenV3IssueResult
  10: string mid                 // user mid
}
```

### 1.3 Flow (email/password, secondary device)
```
1. getRSAKeyInfo(identityProvider=LINE)  →  RSAKey{keynm,nvalue,evalue,sessionKey}
2. Build credential plaintext:  cred = b64(len-prefixed: sessionKey, identifier, password)
   form (classic LINE): string = chr(len(sessionKey)) + sessionKey
                                + chr(len(email))     + email
                                + chr(len(password))  + password
   RSA(nvalue,evalue) PKCS#1 encrypt → encData(hex)
3. loginZ(LoginRequest{ type=ID_CREDENTIAL(0), identityProvider=1,
                         identifier=email, password=keynm+","+encData(version-dependent),
                         keepLoggedIn=true, systemName=model,
                         secret=our E2EE pubkey, e2eeVersion=1 })
   → LoginResult
4. if type==REQUIRE_DEVICE_CONFIRM:
      returns pinCode (display) + verifier
      primary device enters PIN → continueLoginAfterPinVerification(verifier)
      → confirmE2EELogin(E2EE key exchange)  → authToken + certificate
   else type==SUCCESS: take authToken + certificate directly
5. all later requests carry header X-Line-Access: authToken
```
> QR login (primary device scans the code): `createSession`→`createQrCode`→poll `checkQrCodeVerified`→`verifyQrcodeWithE2EE`→`confirmE2EELogin`.

### 1.4 Logout
- `logout()` (AuthService / TalkService, no arguments), invalidates the authToken.
- Clear authToken/certificate locally. TODO: confirm which service holds the method (pending dynamic capture).

---

## 2. Send message

### 2.1 Service and endpoint
- Service: **TalkService**, method `sendMessage`.
- Endpoint: `/S4` (normal) or `/C5` (LINE compact framing, `sendMessageForLineCompactProtocol`, `LegacyTalkServiceClientImpl.c3`).
- client: `cb8/uh.java` (`uhVar.b("sendMessage", args)` sends, `.a("sendMessage", result)` receives).

### 2.2 Thrift structs

**sendMessage_args** (`cb8/eo.java`)
```thrift
sendMessage(1: i32 seq, 2: Message message) → Message
```

**Message** (`cb8/od.java`) — shared by send and receive
```thrift
struct Message {
  1:  string from_                    // sender mid (usually empty on send, server fills it)
  2:  string to                       // recipient mid / group id / room id
  3:  i32    toType                   // MIDType: USER=0, ROOM=1, GROUP=2, SQUARE_CHAT=...
  4:  string id                       // message id (server-generated)
  5:  i64    createdTime
  6:  i64    deliveredTime
  10: string text                     // text content
  14: bool   hasContent
  15: i32    contentType              // NONE/TEXT=0, IMAGE=1, VIDEO=2, AUDIO=3, STICKER=7, ...
  17: binary contentPreview
  18: map<string,string> contentMetadata  // metadata for stickers/links/etc.
  19: byte   sessionId                // E2EE session
  20: list<Chunk> chunks              // E2EE: encrypted ciphertext segments
  21: string relatedMessageId         // reply/quote
  22: i32    messageRelationType      // REPLY=3 ...
  23: i32    readCount
  24: i32    relatedMessageServiceCode
  25: i32    appExtensionType
  27: list   reactions
  28: i64    updatedTime
}
```
> Plain text message: set `to`, `toType`, `text`, `contentType=0`.
> E2EE (on by default for 1-on-1): leave `text` empty, encrypt plaintext into `chunks`, carry `sessionId`/`contentMetadata(e2eeVersion…)`, go through `/ECA5`.

### 2.3 Flow
```
seq = incrementing local sequence number
msg = Message{ to=peer mid, toType=0(USER), text="hi", contentType=0 }
(if E2EE: encrypt text with the shared secret negotiated with the peer → chunks, clear text)
sendMessage(seq, msg)  over /S4 (or /C5 compact)
→ returns Message (with server-assigned id, createdTime)
```

---

## 3. Receive message

### 3.1 Service and endpoint
- Service: **TalkService**, method `sync` (replaces the old `fetchOps`).
- Endpoint: `/S4` for immediate; `/P4` long-poll (70-minute hold) for continuous receive.
- client: `a98/e.java` (`uhVar.b("sync", args)`).

### 3.2 Thrift structs

**sync_args** (`cb8/qo.java` → contains `SyncRequest`)
```thrift
sync(1: SyncRequest request) → SyncResponse
```

**SyncRequest** (`cb8/nh.java`)
```thrift
struct SyncRequest {
  1: i64 lastRevision             // last processed global revision
  2: i32 count                    // max ops to fetch at once
  3: i64 lastGlobalRevision
  4: i64 lastIndividualRevision
  5: i32 fullSyncRequestReason
  6: map<i32,i64> lastPartialFullSyncs
}
```

**SyncResponse** (`cb8/oh.java`)
```thrift
struct SyncResponse {
  1: OperationResponse operationResponse   // incremental events (including messages)
  2: struct fullSyncResponse               // when a full sync is needed
  3: struct partialFullSyncResponse
}
```

**OperationResponse** (`cb8/ee.java`)
```thrift
struct OperationResponse {
  1: list<Operation> operations
  2: bool hasMoreOps                        // true → sync again immediately to continue
  3: struct globalEvents
  4: struct individualEvents
}
```

**Operation** (`cb8/de.java`) — the core of receiving
```thrift
struct Operation {
  1:  i64    revision         // next sync's lastRevision = max(revision)
  2:  i64    createdTime
  3:  i32    type             // OpType, see below
  4:  i32    reqSeq
  5:  string checksum
  7:  i32    status
  10: string param1
  11: string param2
  12: string param3
  20: Message message         // carries the message body on RECEIVE_MESSAGE/SEND_MESSAGE
}
```

**OpType enum** (`cb8/ce.java`, message-related excerpt)
```
SEND_MESSAGE(25)            // sent by self (another device), echo
RECEIVE_MESSAGE(26)         // ★ message received → op.message
SEND_MESSAGE_RECEIPT(27)
RECEIVE_MESSAGE_RECEIPT(28) // peer delivered/read
SEND_CHAT_CHECKED(40)       // read cursor
SEND_CONTENT(43)
SEND_MESSAGE_MYHOME(44)
NOTIFIED_READ_MESSAGE(55)   // peer read
NOTIFIED_TYPING(62)
FAILED_SEND_MESSAGE(54)
DESTROY_MESSAGE(64) / NOTIFIED_DESTROY_MESSAGE(65)  // unsend/destroy
```

### 3.3 Flow
```
loop:
  resp = sync(SyncRequest{ lastRevision=rev, count=100 })  over /P4 (long-poll)
  for op in resp.operationResponse.operations:
      if op.type == RECEIVE_MESSAGE(26):  handle op.message
      if op.type == NOTIFIED_READ_MESSAGE(55): update read state
      rev = max(rev, op.revision)
  if resp.operationResponse.hasMoreOps: sync again immediately
  # long-poll returns on timeout or event, then re-enter the loop
```

---

## 3.5 Dynamic Frida capture results (2026-12-02, disposable environment)

On a rootable `line_re` AVD (google_apis API35, clean install of LINE 26.11.0), frida-server 16.7.19 + attach (not spawn, to dodge anti-tamper).
Hook point: `org.apache.thrift.o.b/a` (send/recv of all Thrift services; struct `toString()` preserves field names). **Zero account** (clean install, never logged in throughout).

### Key finding: the current login is session-based, not the static loginZ
The real pre-login handshake captured (plaintext):
```
>>> openSession(OpenSessionRequest{metaData:{}})
<<< authSessionId = "<AUTH_SESSION_ID>"   // session token for the whole login flow
>>> getCountryInfo(authSessionId, SimCard{countryCode:us, hni:310260, carrierName:T-Mobile})
<<< GetCountryInfoResponse{countryCode:US, countryInEEA:false, countrySetOfEEA:[...]}
>>> lookupAvailableEap(LookupAvailableEapRequest{authSessionId})
<<< LookupAvailableEapResponse{availableEap:[APPLE, GOOGLE]}     // external login providers
>>> getPhoneVerifSupportedCountriesForMig(authSessionId)
<<< {phoneVerifSupportedCountries:[TW, HK, TH, JP, KR]}
```
- Current main login flow: `openSession` first obtains an `authSessionId` (not the static loginZ/RSAKey) → every subsequent auth call carries this authSessionId → choose a login method (phone / Apple / Google / QR transfer) → phone verification (PIN) or EAP → complete and obtain authToken.
- Transport confirmation: the FRAME hook captured `82 21 01 11 676574...` (`getRepairElements`), protocol id **0x82**, byte-for-byte identical to what the Go client produces.
- The static `loginZ(LoginRequest)` (§1.2) is the **legacy path** (`LegacyTalkService`, still in the binary); third-party clients (CHRLINE-style) mostly still use it; the current UI uses the session-based flow.
- Anti-tamper: LINE runs `getRepairElements` (integrity check) at startup; frida **spawn** is detected and suicides, but **attach to an already-running process** works.

### Full pre-login flow (real capture, 2026-12-02, disposable number <PHONE>)
```
openSession(OpenSessionRequest{metaData:{}}) → authSessionId
getCountryInfo(authSessionId, SimCard{countryCode,hni,carrierName})
lookupAvailableEap(authSessionId) → [APPLE, GOOGLE]
getPhoneVerifSupportedCountriesForMig(authSessionId) → [TW,HK,TH,JP,KR]
getPhoneVerifMethodV2(authSessionId, Device{udid,deviceModel}, UserPhoneNumber{phoneNumber,countryCode}) → {availableMethods:[SMS,IVR], prettifiedPhoneNumber}
requestToSendPhonePinCode(authSessionId, UserPhoneNumber{phoneNumber,countryCode}, verifMethod:SMS)
   → AuthException(code:HUMAN_VERIFICATION_REQUIRED, webAuthDetails:{baseUrl:https://w.line.me/sec/v3/recaptcha, token:lsct_acct_init <uuid>})
```
- **Anti-bot**: registering a new device/number requires passing a **reCAPTCHA** (`w.line.me/sec/v3/recaptcha`) before SMS. Automation is blocked here by the CAPTCHA — needs a human. A Go client doing bulk operations hits the same human-verification gate.
- After passing CAPTCHA, expected: `verifyPhonePinCode(authSessionId, pinCode)` → account login/registration complete → authToken.

### Not yet captured (needs manual reCAPTCHA + SMS)
- Phone PIN verification (`requestToSendPhonePinCode`/`verifyPhonePinCode`) and login completion (authToken issuance).
- Real packets of `sendMessage` / `sync` (post-login over `/S4`, captured as raw bytes by the `o98.c.write` FRAME hook, for byte-level comparison against Go).

## 3.6 Friend-add flows (real capture, interactive testing)

All captured with the readable `org.apache.thrift.o.b/a` hook. The interop target was a real test account.

### By ID / by QR code (link/scan) — same method, distinguished by union
```
findContactBySearchIdOrTicketV3(FindContactBySearchIdOrTicketV3Request(
    identifier: union {
      searchId: "<LINE ID>"        // by ID
      ticket:   "<ticket>"         // by QR/link: QR content = https://line.me/ti/p/<ticket>
    }))
→ GetContactV3Response(targetUserMid, userType:USER, targetProfileDetail{profileName, picturePath, musicProfile})
   or RejectedException(NOT_FOUND)
```
- Scanning a QR, tapping a QR link, or manually opening `line.me/ti/p/<ticket>` all resolve to the same ticket → the same method.
- After lookup, pressing "Add":
```
addFriendByMid(AddFriendByMidRequest(
    reqSeq, userMid:<target mid>,
    tracking:AddFriendTracking(reference:{"screen":"friendAdd:idSearch"|"friendAdd:qr", spec:"native"},
             trackingMetaV2: union { searchId:AddMetaBySearchId(searchId) | ticket:... })))
→ AddFriendByMidResponse()   // success
```

### By phone number
```
findContactByPhoneV3(FindContactByPhoneV3Request(phone:"<E.164, e.g. +886912345678>"))
→ GetContactV3Response(...)  or  RejectedException(NOT_FOUND)
```
- Number must be E.164 (drop the local leading 0).
- **Privacy**: if the peer has not enabled "allow being added by phone number", it returns `NOT_FOUND` (confirmed in testing). After lookup, add the same way via `addFriendByMid`.

### Display your own QR code (let others add you)
- Methods: `reissueUserTicket` / `getUserTicket` (`UserTicket` struct in `cb8/wp.java`: id, expirationTime, maxUseCount…).
- My QR content = `https://line.me/ti/p/<my ticket id>`; a peer scans it → takes the ticket branch above.

## 3.7 E2EE message send/receive (real capture, 1-on-1 interactive testing)

1-on-1 chats are **E2EE by default** (groups/Keep Memo are not encrypted). Real flow:

### Send (E2EE)
```
1. negotiateE2EEPublicKey(mid:<peer mid>)
   → E2EENegotiationResult(allowedTypes:[...], publicKey:E2EEPublicKey(version:1, keyId, keyData:<32B Curve25519>))
2. local side does ECDH with own private key + peer public key → shared secret, AES-encrypt plaintext → chunks
3. sendMessage(seq, Message{to:peer mid, toType:USER, text:""(empty),
      contentMetadata:{e2eeVersion:2}, sessionId, chunks:[...ciphertext...]})  // goes through the /C5 or /ECA5 compact opcode path
```
> The current sendMessage uses **LINE's custom compact (numeric opcode)**, not the standard `b("sendMessage")`, so it does not appear in the readable hook; but the send succeeds and its echo (SEND_MESSAGE op) is captured in sync.

### Receive — real capture of the peer's reply
```
sync(SyncRequest{lastRevision})
→ OperationResponse(operations:[
    Operation(revision:22, type:RECEIVE_MESSAGE(26), message:Message(
       from:<peer mid>, to:<my mid>, toType:USER, id:<MSG_ID>,
       createdTime, hasText:false, contentType:NONE,
       contentMetadata:{e2eeVersion=2}, sessionId:0,
       chunks:[c0,c1,c2,c3,c4]))   // ★ plaintext is not in text, but in 5 E2EE ciphertext segments
  )])
```
- **Verification conclusion**: 1-on-1 send/receive plaintext lives in `chunks` (E2EE v2, Curve25519+AES), with `text`/`hasText` empty. The `Message`/`Operation`/`SyncResponse` structs match the static analysis exactly and agree with the Go client definitions.

### E2EE v2 encrypt/decrypt scheme (decompilation-confirmed: `h68/m.java` decrypt + `h68/d.java` key schedule)
```
shared  = X25519(myPriv, peerPub)                         // 32B ECDH (h68/d.i → curve25519)
salt    = chunks[0] (16B)
gcmKey  = SHA-256(shared ‖ salt ‖ "Key")                  // h68/d.f, 32B AES-256 key
iv      = chunks[2] (12B)                                  // GCMParameterSpec(128, iv)
AAD     = to_mid(33) ‖ from_mid(33) ‖ senderKeyId(i32BE) ‖ receiverKeyId(i32BE)
          ‖ version(i32BE=2) ‖ contentType(i32BE)          // h68/m.java b(), 82B, ★non-empty
plain   = AES-256-GCM.Open(gcmKey, iv, chunks[1], AAD)     // 128-bit tag
the plaintext itself is JSON: {"text":"..."} (or location/image/etc.) — not a raw string (h68/m.java line~133)
chunks  = [salt(16), ciphertext‖tag(N+16), iv(12), senderKeyId(4BE), receiverKeyId(4BE)]
```
- chunk[3]/[4] are both sides' E2EE keyIds (from `negotiateE2EEPublicKey`'s `E2EEPublicKey.keyId` / your own registered `registerE2EEPublicKey`).
- E2EE v1 (old) uses `AES/CBC/PKCS7` + a derived IV (`SHA-256(shared‖salt‖"IV")` XOR-folded to 16B); v2 uses the GCM+AAD above.
- The Go client already implements v2 (`line/e2ee.go`: `EncryptE2EEMessage`/`DecryptE2EEMessage` + `E2EEMeta` AAD), consistent with this.
- Messages you send also come back to your own sync as a `type:SEND_MESSAGE(25)` op (multi-device sync).

## 4. Pending dynamic verification (to fill in the Frida phase)
- [ ] Exact encoding of `loginZ`'s password field (keynm prefix format, v3 token).
- [ ] Whether sendMessage goes through `/S4` or `/C5`; the actual byte layout of the compact framing.
- [ ] E2EE: `chunks` encryption details (Curve25519 + AES-GCM? salt/iv source), how sessionId is obtained.
- [ ] Actual values and signing of `X-Line-Application` / `X-LCS`.
- [ ] Which service holds the logout method.

> The structs above are for Go client implementation; the dynamic phase only captures real packet bytes for offline comparison, without connecting the main account.

## 5. Real-server end-to-end validation (passed)

Using a disposable account's token, the Go client hits the real LINE gateway directly to validate the whole stack:

- **Actual gateway** (from `com_linecorp_legy_conn_info.json`): `legy-us.aws.line-apps.com:443` (http2/tls, primary); `legy-backup.line-apps.com` (backup). `gw.line-apps.com` is a GSLB name and does not resolve directly.
- **No LEGY X-LCS handshake needed**: a plain HTTPS/HTTP2 POST of Thrift Compact to `/S4` is enough (X-LCS is only a header-encryption optimization).
- **Auth**: `X-Line-Access` must carry the **TokenV3 JWT accessToken**; the legacy authToken (`uf…:…`) returns the Thrift exception `"Authentication Failed."`.
- Headers: `X-Line-Access: <JWT>`, `X-Line-Application: ANDROID\t<ver>\tAndroid OS\t<osver>`, `x-lal: <locale>`, `Content-Type: application/x-thrift`.

### Measured result
```
POST https://legy-us.aws.line-apps.com/S4   body = Compact(getProfile(syncReason:0))
X-Line-Access = JWT  → HTTP 200, Thrift REPLY getProfile,
                       Profile.mid = <SELF_MID>   ← fully decoded on the Go side
X-Line-Access = authToken(legacy) → Thrift EXCEPTION "Authentication Failed."
```
→ Go's Compact encoding is accepted and processed by the real LINE and returns the correct Profile; the protocol stack passes end-to-end.
> Tool: `goclient/cmd/live-test` (token supplied via environment variable, nothing hardcoded; used only against your own disposable account).

---

## 6. Client capabilities, token acquisition, device binding (FAQ)

### 6.1 Which auth modes does the Go framework provide?
| Mode | What it is | Status in framework |
|---|---|---|
| **Token reuse** | Present an already-issued access token (`X-Line-Access`) as an additional client | ✅ **Validated end-to-end** (`cmd/live-test` calls getProfile against the real gateway successfully) |
| **Secondary-device login (QR)** | Primary device scans a QR to authorize a sub-device | ⚠️ **Structs only** (`LoginType.QRCODE=1`, `LoginRequest`/`LoginResult`); the session-based QR flow is not wired |
| **Primary login / account transfer** | Full phone-number registration as the primary device | 📄 **Documented only** (§1, §3.5), not implemented in code. **Logs out other devices.** |

> To coexist with an existing account without disruption, use token reuse. A full primary login triggers an account transfer and logs out the other devices.

### 6.2 How do you obtain a token to reuse? Does it require root?
- The access token lives inside a **logged-in LINE client**. LINE's transport is cert-pinned (`libssl3line.so`), so a plain network MITM **cannot capture it**.
- Acquisition paths:
  - **Frida hook on a running LINE process** (what this project used) → needs a **rootable** device/emulator, or a repackaged debuggable APK.
  - Read from app-private storage (`/data/data/jp.naver.line.android/`) → needs **root**.
  - ⇒ Reusing an **existing account's** token effectively **requires root** (or a modified client).
- **Root-free alternative**: **mint a fresh token** by running the auth flow yourself for an account you control (phone registration). That is a **brand-new primary login, not reuse**, and **logs out that account's other devices**.

### 6.3 How do you get `did` (device id)?
- `did` is a **claim inside the TokenV3 JWT access token** → base64url-decode the JWT payload and you see `did` / `ctype`(ANDROID) / `cmode`(PRIMARY). **If you have the token, you have the did** — no extra root needed.
- Or read it from app-private storage (needs root); or, when **self-registering**, you generate your own UDID as the did and own it.

### 6.4 Account-safety summary (the three common questions)
- **Does moving to the Go framework reset the account / lose messages?** The account is not reset (unless you actively delete it). 1-on-1 chat history is E2EE, stored locally on each device, not on the server; token reuse / secondary login → no loss (the new client simply cannot see old local history); a full primary login → logs out the old device, and old messages need the "chat history transfer QR" to be carried over.
- **Can it log in simultaneously with the existing account?** Yes (reusing the same token is a parallel session, verified). Note that if both sides poll the same `/P4` long-poll revision stream, they contend for events.
- **Is there platform binding?** The code itself is pure Go, cross-platform, no binding; but the token/session is bound to `did` + `ctype:ANDROID` + `cmode:PRIMARY`, so when reusing an Android token the headers must declare ANDROID.

---

## 7. Implementing a client — parameter provenance & worked examples (M0+)

This section is written for a third party with **no traffic capture and no Frida**.
Every parameter is tagged with how to obtain it. See [ROADMAP.md](../ROADMAP.md).

### 7.1 Provenance model
Each field is one of:
- **const** — a fixed value (given here).
- **client-gen** — you generate it (rule/format given).
- **server** — returned by a prior call (the call is named).
- **derive** — computed from other values (formula given).

### 7.2 Transport headers (every Thrift request)
| header | provenance | value / rule |
|---|---|---|
| `X-Line-Access` | server (from a login/token flow) or reuse | the **TokenV3 JWT accessToken** (not the legacy `authToken`, which the gateway rejects with `Authentication Failed.`). See §5, §2-of-ROADMAP token flows. |
| `X-Line-Application` | const (per build) | TAB-separated `clientType\tappVersion\tosName\tosVersion`, e.g. `ANDROID\t26.11.0\tAndroid OS\t15`. `clientType` must match the token's `ctype`. |
| `x-lal` | client-gen | accept-language, e.g. `en_US`, `zh-Hant_TW`. |
| `Content-Type` | const | `application/x-thrift`. |
| `User-Agent` | const | `Line/<appVersion>`, e.g. `Line/26.11.0`. |
| `Accept-Encoding` | const | `gzip, deflate`. |

`X-LCS`/`X-LHM`/`X-LPV` are **not required** for a plain HTTPS/HTTP2 POST to the
gateway (they are a LEGY header-encryption optimization). Confirmed in §5.

### 7.3 Identity values
| value | provenance | notes |
|---|---|---|
| `accessToken` | server / reuse | JWT; its payload carries `ctype` (ANDROID), `cmode` (PRIMARY), `did`, `sub`(=mid). base64url-decode the middle segment to read them — so **if you have the token you already have `did` and your mid**. |
| `did` (device id) | client-gen (at registration) / read from token | a UDID string you generate once at registration and the account is then bound to; for a reused token it is fixed (the `did` claim). |
| `reqSeq` / message `seq` | client-gen | a per-client integer you increment from 1. |
| `mid` | server | your own mid is the token's `sub`; a peer's mid comes from a contact lookup (§3.6). |

### 7.4 Worked example — getProfile (read-only, the M0 call)
```
POST https://legy-us.aws.line-apps.com/S4
X-Line-Access: <TokenV3 JWT accessToken>
X-Line-Application: ANDROID<TAB>26.11.0<TAB>Android OS<TAB>15
x-lal: en_US
Content-Type: application/x-thrift
User-Agent: Line/26.11.0

body (Thrift Compact, hex):
  8221010a67657450726f66696c65150000
  ├ 82            protocol id 0x82
  ├ 21            messageType=CALL(1) + version
  ├ 01            seq = 1 (reqSeq, client-gen)
  ├ 0a            method name length = 10
  ├ 67...65       "getProfile"
  ├ 15            field header: type I32, id delta +1  → field 1 = syncReason
  ├ 00            zigzag varint 0  → syncReason = 0
  └ 00            field STOP

→ HTTP 200, Thrift Compact REPLY "getProfile":
    getProfile_result{ 0: Profile }        // field 0 = success struct
    Profile{ 1: mid(string)=<your mid>, 22: displayName(string), ... }  // cb8/g7.java
```
Reproduce with `line.NewClient(accessToken).GetProfile(ctx)` — it returns `Profile.Mid`.
If you get `Authentication Failed.`, you are sending the legacy `authToken`, not the
TokenV3 `accessToken` (§5).

---

## 8. Send & receive messaging — end-to-end (M1, verified live)

### 8.1 Receive: the sync bootstrap
There is no `getLastOpRevision`/`fetchOps` in 26.11.0; use `sync` only.
```
sync(SyncRequest{ lastRevision: 0, count: 1 })
  → SyncResponse{ 2: FullSyncResponse{ 2: i64 revision } }   // the current global revision
then loop:
sync(SyncRequest{ lastRevision: rev, count: 100 }) over /S4 (or /P4 to long-hold)
  → OperationResponse{ 1: list<Operation>, 2: hasMoreOps }
  rev = max(rev, op.revision); if hasMoreOps, sync again immediately.
```
`RECEIVE_MESSAGE(26)` / `SEND_MESSAGE(25)` ops carry `op.message`.

### 8.2 E2EE identity (required for 1-on-1, incl. self)
A reused-token client does not have the app's E2EE private key, so **register your
own X25519 keypair** (side effect: adds a key to the account — throwaway only).
```
registerE2EEPublicKey(1: i32 reqSeq, 2: E2EEPublicKey{ 1: version=1, 4: keyData=<32B X25519 pub> })
  → E2EEPublicKey{ 2: keyId }                 // keyId: server-assigned (server)
negotiateE2EEPublicKey(2: string mid)
  → E2EENegotiationResult{ 2: publicKey:E2EEPublicKey{keyId,keyData}, 3: specVersion=2, 1: allowedTypes:set<i32> }
```
| value | provenance | notes |
|---|---|---|
| your keyData | client-gen | 32-byte X25519 public key; the private key stays on the client (persist it — re-registering rotates keys and old messages become undecryptable). |
| your keyId | server | returned by registerE2EEPublicKey; persist with the keypair. |
| peer keyData/keyId | server | from negotiateE2EEPublicKey(peerMid). |

### 8.3 Send an E2EE message (over /S4, no /C5 needed)
```
neg  = negotiateE2EEPublicKey(to)
shared = X25519(myPriv, neg.publicKey.keyData)
chunks = E2EE-v2-encrypt(JSON {"text":...}, shared, meta)     // §3.7; chunks=[salt,ct+tag,iv,sKeyId,rKeyId]
sendMessage(seq, Message{
   2: to, 3: toType=USER(0), 15: contentType=NONE(0),
   18: contentMetadata={ "e2eeVersion":"2" },
   20: chunks })                                              // NOTE: field 10 text MUST be omitted
```
**Hard-won rules (server exceptions):**
- Omit the `text` field entirely when sending chunks, or you get `TalkException code=81 "message is not null"`.
- 1-on-1 (incl. messaging your own mid) rejects plaintext: `code=82 "can not send using plain mode"` — E2EE is mandatory.
- `/S4 sendMessage` accepts E2EE chunks directly; the `/C5`/`/ECA5` compact-opcode paths are not required for this.

| chunk field | provenance | |
|---|---|---|
| `salt` (chunks[0], 16B) | client-gen | random per message |
| `iv` (chunks[2], 12B) | client-gen | random per message |
| `senderKeyId` (chunks[3], 4B BE) | server (your keyId) | from registerE2EEPublicKey |
| `receiverKeyId` (chunks[4], 4B BE) | server (peer keyId) | from negotiateE2EEPublicKey |
| `reqSeq`/`seq` | client-gen | increment from 1 |

Verified live: `Client.SendE2EEMessage(ctx, to, text)` → the message returns via
`Sync` as a `SEND_MESSAGE(25)` op whose `chunks` decrypt (with `DecryptSelf`/
`DecryptE2EEMessage`) back to the original text.
