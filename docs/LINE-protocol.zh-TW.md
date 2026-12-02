# LINE Android 協定分析 — 登入/登出 + 收發訊息

> 目標版本:**LINE 26.11.0** (`jp.naver.line.android`, versionCode 261100124), arm64
> 來源:AVD `line` 拉出的 base.apk + arm64 split,靜態反編譯 (jadx 1.5.5 + REA/Ghidra/Hopper)
> 分析日期:2026-12-02。帳號零接觸(純離線分析 APK)。

---

## 0. 總覽架構

```
 Go/App  ──Thrift(Compact 0x82)──►  LEGY transport (HTTPS/HTTP2)  ──►  LINE gateway
                                     headers: X-Line-Access 等
```

三層:
1. **應用層 = Apache Thrift**,**Compact Protocol**(protocol id `0x82`,zigzag varint)。
   - 確認點:`hh8/b.java` extends `hh8/g`(TProtocol base);`N((byte)-126)` 寫 0x82;`A(int)` 寫 zigzag `(i>>31)^(i<<1)`;line 463 `"Expected protocol id 0x82"`。
   - Thrift runtime 被混淆成 `org.apache.thrift.*`(單字母)+ `hh8.*`。
   - struct 欄位名完整保留(在 `TField`/metadata),`new hh8.c("name",(byte)type,id)`。
2. **傳輸層 = LEGY**(`com.linecorp.legy`,LINE Event GateWaY)。自訂長連線/長輪詢,端點路徑動態解析(`com_linecorp_legy_conn_info.json`)。走改過的 TLS(`libcrypto3line.so`/`libssl3line.so`,含 cert pinning)。
3. **native**:`liblegy.so`(傳輸框架)、`libcrypto3line/libssl3line`(TLS+pinning)。E2EE 金鑰交換在 Java 層(Curve25519)。

### Thrift 型別 byte(Compact)
`2=BOOL 3=BYTE 4=DOUBLE 6=I16 8=I32 10=I64 11=STRING/BINARY 12=STRUCT 13=MAP 14=SET 15=LIST`

### 端點(`o40/a.java` enum,path + timeout ms)
| 名稱 | path | 用途 |
|---|---|---|
| NORMAL | `/S4` | TalkService 主要同步呼叫(sendMessage、sync 等) |
| COMPACT_MESSAGE | `/C5` | sendMessage(LINE 自訂 compact 封裝) |
| COMPACT_PLAIN_MESSAGE | `/CA5` | 明文 compact 訊息 |
| EE_MESSAGE | `/ECA5` | E2EE 加密訊息 |
| LONG_POLLING | `/P4` | 收訊長輪詢(timeout 4,200,000ms≈70min) |
| NORMAL_POLLING | `/NP4` | 一般輪詢 |
| CANCEL_LONGPOLLING | `/CP4` | 取消長輪詢 |
| TYPING | `/TS` | 打字中 |
| CONN_INFO | `/R2` | 連線資訊 |
| SQUARE | `/SQ1` | OpenChat(另一套 SquareService) |
| (auth) | `/api/v4p/rs` | AuthService 登入/註冊會話 |

### 傳輸 HTTP header
| header | 意義 |
|---|---|
| `X-Line-Access` / `X-Line-AccessToken` | authToken(登入後取得) |
| `X-Line-Application` | app 類型/版本/平台字串,如 `ANDROID\t26.11.0\tAndroid OS\t15` |
| `x-lal` | accept-language,如 `zh-Hant_TW` |
| `X-LCS` | LEGY client 公鑰握手相關 |
| `X-LHM` | HTTP method hint |
| `X-LPV` | LEGY protocol version |
| `X-Line-Mid` / `X-Line-UserId` | 使用者 mid |
| `X-Line-Channel-AccessToken` | channel token(LIFF 等) |

---

## 1. 登入(Login)

### 1.1 服務與端點
- Service:**AuthService**(client repo:`dv4/a.java` = `AuthServiceRepository`,次要裝置登入)。
- 端點:`/api/v4p/rs`(`cv4/k0.java`)。
- 方法:`loginZ(LoginRequest)` → `LoginResult`(次要裝置 email/密碼);QR 走 `createSession`/`checkQrCodeVerified`/`verifyQrcodeWithE2EE`/`confirmE2EELogin`。
- LoginType enum(`cb8/kd.java`):`ID_CREDENTIAL(0)`、`QRCODE(1)`、`EE(2)`。

### 1.2 Thrift 結構

**RSAKey**(`getRSAKeyInfo(provider)` 回傳,`cb8/ef.java`)
```thrift
struct RSAKey {
  1: string keynm       // 金鑰識別名,放進後續請求
  2: string nvalue       // RSA modulus (hex)
  3: string evalue       // RSA exponent (hex)
  4: string sessionKey   // 這次登入的 session key,組進憑證明文
}
```

**LoginRequest**(`cb8/hd.java`,送進 loginZ)
```thrift
struct LoginRequest {
  1:  i32    type            // LoginType: ID_CREDENTIAL=0 / QRCODE=1 / EE=2
  2:  i32    identityProvider // LINE=1, NAVER_KR=2, ...
  3:  string identifier       // email/帳號
  4:  string password         // RSA 加密後的憑證(見 1.3)
  5:  bool   keepLoggedIn
  6:  string accessLocation   // IP/地點,可 null
  7:  string systemName       // 裝置名 (Build.MODEL)
  8:  string certificate      // 已綁定裝置的憑證(有則免 PIN)
  9:  string verifier         // PIN 驗證後取得的 verifier
  10: string secret           // E2EE:本機 Curve25519 公鑰 (base64)
  11: i32    e2eeVersion       // E2EE 版本 (目前 1)
  12: string modelName        // Build.MODEL
}
```
> 組裝邏輯見 `dv4/a.java` `c()`:field4 = RSA 加密憑證,field10 secret = E2EE 公鑰。

**LoginResult**(`cb8/id.java`,loginZ 回傳)
```thrift
struct LoginResult {
  1:  string authToken           // 成功→之後所有請求的 X-Line-Access
  2:  string certificate         // 裝置憑證,存起來下次免 PIN
  3:  string verifier            // 需裝置確認時回傳,配合 PIN 流程
  4:  string pinCode             // 顯示在本機,要求主裝置輸入
  5:  i32    type                // LoginResultType: SUCCESS / REQUIRE_DEVICE_CONFIRM / REQUIRE_QRCODE ...
  6:  i64    lastPrimaryBindTime
  7:  string displayMessage
  8:  struct sessionForSMSConfirm
  9:  struct tokenV3IssueResult
  10: string mid                 // 使用者 mid
}
```

### 1.3 流程(email/密碼,次要裝置)
```
1. getRSAKeyInfo(identityProvider=LINE)  →  RSAKey{keynm,nvalue,evalue,sessionKey}
2. 組明文憑證:  cred = b64(len-prefixed: sessionKey, identifier, password)
   形式(經典 LINE): string = chr(len(sessionKey)) + sessionKey
                              + chr(len(email))     + email
                              + chr(len(password))  + password
   以 RSA(nvalue,evalue) PKCS#1 加密 → encData(hex)
3. loginZ(LoginRequest{ type=ID_CREDENTIAL(0), identityProvider=1,
                         identifier=email, password=keynm+","+encData(視版本),
                         keepLoggedIn=true, systemName=model,
                         secret=我方E2EE公鑰, e2eeVersion=1 })
   → LoginResult
4. if type==REQUIRE_DEVICE_CONFIRM:
      回傳 pinCode(顯示) + verifier
      主裝置輸入 PIN → continueLoginAfterPinVerification(verifier)
      → confirmE2EELogin(E2EE 金鑰交換)  → authToken + certificate
   else type==SUCCESS: 直接拿 authToken + certificate
5. 之後所有請求帶 header X-Line-Access: authToken
```
> QR 登入(主裝置掃碼):`createSession`→`createQrCode`→輪詢`checkQrCodeVerified`→`verifyQrcodeWithE2EE`→`confirmE2EELogin`。

### 1.4 登出(Logout)
- `logout()`(AuthService / TalkService,無參數),使 authToken 失效。
- 本機清掉 authToken/certificate。TODO:確認方法所在 service(待動態補)。

---

## 2. 發送訊息(Send)

### 2.1 服務與端點
- Service:**TalkService**,method `sendMessage`。
- 端點:`/S4`(一般)或 `/C5`(LINE compact 封裝,`sendMessageForLineCompactProtocol`,`LegacyTalkServiceClientImpl.c3`)。
- client:`cb8/uh.java`(`uhVar.b("sendMessage", args)` 送、`.a("sendMessage", result)` 收)。

### 2.2 Thrift 結構

**sendMessage_args**(`cb8/eo.java`)
```thrift
sendMessage(1: i32 seq, 2: Message message) → Message
```

**Message**(`cb8/od.java`)— 收發共用
```thrift
struct Message {
  1:  string from_                    // 寄件者 mid(送出時通常空,server 填)
  2:  string to                       // 收件者 mid / group id / room id
  3:  i32    toType                   // MIDType: USER=0, ROOM=1, GROUP=2, SQUARE_CHAT=...
  4:  string id                       // 訊息 id(server 產生)
  5:  i64    createdTime
  6:  i64    deliveredTime
  10: string text                     // 文字內容
  14: bool   hasContent
  15: i32    contentType              // NONE/TEXT=0, IMAGE=1, VIDEO=2, AUDIO=3, STICKER=7, ...
  17: binary contentPreview
  18: map<string,string> contentMetadata  // 貼圖/連結等的 metadata
  19: byte   sessionId                // E2EE session
  20: list<Chunk> chunks              // E2EE:加密後的分段密文
  21: string relatedMessageId         // 回覆/引用
  22: i32    messageRelationType      // REPLY=3 ...
  23: i32    readCount
  24: i32    relatedMessageServiceCode
  25: i32    appExtensionType
  27: list   reactions
  28: i64    updatedTime
}
```
> 純文字訊息:設 `to`、`toType`、`text`、`contentType=0`。
> E2EE(1對1 預設開):`text` 留空,明文加密後放 `chunks`,並帶 `sessionId`/`contentMetadata(e2eeVersion…)`,走 `/ECA5`。

### 2.3 流程
```
seq = 遞增本機序號
msg = Message{ to=對方mid, toType=0(USER), text="hi", contentType=0 }
(若 E2EE: 用與對方協商的 shared secret 加密 text → chunks, 清空 text)
sendMessage(seq, msg)  over /S4(或 /C5 compact)
→ 回傳 Message(含 server 指派的 id, createdTime)
```

---

## 3. 接收訊息(Receive)

### 3.1 服務與端點
- Service:**TalkService**,method `sync`(取代舊 `fetchOps`)。
- 端點:即時用 `/S4`;持續收訊用 `/P4` 長輪詢(70 分鐘 hold)。
- client:`a98/e.java`(`uhVar.b("sync", args)`)。

### 3.2 Thrift 結構

**sync_args**(`cb8/qo.java` → 內含 `SyncRequest`)
```thrift
sync(1: SyncRequest request) → SyncResponse
```

**SyncRequest**(`cb8/nh.java`)
```thrift
struct SyncRequest {
  1: i64 lastRevision             // 上次已處理的 global revision
  2: i32 count                    // 一次最多取幾個 op
  3: i64 lastGlobalRevision
  4: i64 lastIndividualRevision
  5: i32 fullSyncRequestReason
  6: map<i32,i64> lastPartialFullSyncs
}
```

**SyncResponse**(`cb8/oh.java`)
```thrift
struct SyncResponse {
  1: OperationResponse operationResponse   // 增量事件(含訊息)
  2: struct fullSyncResponse               // 需要 full sync 時
  3: struct partialFullSyncResponse
}
```

**OperationResponse**(`cb8/ee.java`)
```thrift
struct OperationResponse {
  1: list<Operation> operations
  2: bool hasMoreOps                        // true→立刻再 sync 續取
  3: struct globalEvents
  4: struct individualEvents
}
```

**Operation**(`cb8/de.java`)— 收訊核心
```thrift
struct Operation {
  1:  i64    revision         // 下次 sync 的 lastRevision = max(revision)
  2:  i64    createdTime
  3:  i32    type             // OpType,見下
  4:  i32    reqSeq
  5:  string checksum
  7:  i32    status
  10: string param1
  11: string param2
  12: string param3
  20: Message message         // RECEIVE_MESSAGE/SEND_MESSAGE 時帶訊息本體
}
```

**OpType enum**(`cb8/ce.java`,訊息相關節錄)
```
SEND_MESSAGE(25)            // 自己(其他裝置)送出,回音
RECEIVE_MESSAGE(26)         // ★ 收到訊息 → op.message
SEND_MESSAGE_RECEIPT(27)
RECEIVE_MESSAGE_RECEIPT(28) // 對方已讀/已收
SEND_CHAT_CHECKED(40)       // 已讀游標
SEND_CONTENT(43)
SEND_MESSAGE_MYHOME(44)
NOTIFIED_READ_MESSAGE(55)   // 對方已讀
NOTIFIED_TYPING(62)
FAILED_SEND_MESSAGE(54)
DESTROY_MESSAGE(64) / NOTIFIED_DESTROY_MESSAGE(65)  // 收回/銷毀
```

### 3.3 流程
```
loop:
  resp = sync(SyncRequest{ lastRevision=rev, count=100 })  over /P4(長輪詢)
  for op in resp.operationResponse.operations:
      if op.type == RECEIVE_MESSAGE(26):  處理 op.message
      if op.type == NOTIFIED_READ_MESSAGE(55): 更新已讀
      rev = max(rev, op.revision)
  if resp.operationResponse.hasMoreOps: 立刻再 sync
  # 長輪詢 timeout 或有事件就返回,重新進 loop
```

---

## 3.5 動態 Frida 捕捉結果(2026-12-02,拋棄環境)

在可 root 的 `line_re` AVD(google_apis API35,乾淨安裝 LINE 26.11.0)上,frida-server 16.7.19 + attach(非 spawn,避開反篡改)。
Hook 點:`org.apache.thrift.o.b/a`(所有 Thrift 服務的 send/recv,struct `toString()` 保留欄位名)。**零帳號**(全程用乾淨安裝、未登入)。

### 關鍵發現:新版登入是 session-based,不是靜態看到的 loginZ
真實抓到的登入前握手(明文):
```
>>> openSession(OpenSessionRequest{metaData:{}})
<<< authSessionId = "<AUTH_SESSION_ID>"   // 整個登入流程的 session token
>>> getCountryInfo(authSessionId, SimCard{countryCode:us, hni:310260, carrierName:T-Mobile})
<<< GetCountryInfoResponse{countryCode:US, countryInEEA:false, countrySetOfEEA:[...]}
>>> lookupAvailableEap(LookupAvailableEapRequest{authSessionId})
<<< LookupAvailableEapResponse{availableEap:[APPLE, GOOGLE]}     // 外部登入提供者
>>> getPhoneVerifSupportedCountriesForMig(authSessionId)
<<< {phoneVerifSupportedCountries:[TW, HK, TH, JP, KR]}
```
- 現行主要登入流程:`openSession` 先拿 `authSessionId`(不是靜態的 loginZ/RSAKey)→ 之後每個 auth 呼叫都帶這個 authSessionId → 選登入方式(phone / Apple / Google / QR transfer)→ 電話驗證(PIN)或 EAP → 完成取得 authToken。
- 傳輸確認:FRAME hook 抓到 `82 21 01 11 676574...`(`getRepairElements`),protocol id **0x82**,與 Go client 產生的 byte 格式完全一致。
- 靜態的 `loginZ(LoginRequest)`(§1.2)是 **legacy 路徑**(`LegacyTalkService`,仍在程式內),第三方 client(CHRLINE 類)多半仍用它;新版 UI 走 session-based。
- 反篡改:LINE 啟動時跑 `getRepairElements`(完整性檢查);frida **spawn** 會被偵測自殺,**attach 到已運行行程**可行。

### 完整登入前流程(真實捕捉,2026-12-02,拋棄號碼 <PHONE>)
```
openSession(OpenSessionRequest{metaData:{}}) → authSessionId
getCountryInfo(authSessionId, SimCard{countryCode,hni,carrierName})
lookupAvailableEap(authSessionId) → [APPLE, GOOGLE]
getPhoneVerifSupportedCountriesForMig(authSessionId) → [TW,HK,TH,JP,KR]
getPhoneVerifMethodV2(authSessionId, Device{udid,deviceModel}, UserPhoneNumber{phoneNumber,countryCode}) → {availableMethods:[SMS,IVR], prettifiedPhoneNumber}
requestToSendPhonePinCode(authSessionId, UserPhoneNumber{phoneNumber,countryCode}, verifMethod:SMS)
   → AuthException(code:HUMAN_VERIFICATION_REQUIRED, webAuthDetails:{baseUrl:https://w.line.me/sec/v3/recaptcha, token:lsct_acct_init <uuid>})
```
- **反機器人**:新裝置/新號碼註冊 SMS 前需過 **reCAPTCHA**(`w.line.me/sec/v3/recaptcha`)。自動化到此被 CAPTCHA 擋住——需人工過關。Go client 要大量操作時會遇到同樣的 human-verification gate。
- 過 CAPTCHA 後預期:`verifyPhonePinCode(authSessionId, pinCode)` → 帳號登入/註冊完成 → authToken。

### 尚未捕捉(需人工過 reCAPTCHA + SMS)
- 電話 PIN 驗證(`requestToSendPhonePinCode`/`verifyPhonePinCode`)與登入完成(authToken 簽發)。
- `sendMessage` / `sync` 的真實封包(登入後經 `/S4`,會被 `o98.c.write` FRAME hook 抓到原始 bytes,供 Go byte 級對照)。

## 3.6 加好友流程(真實捕捉,互動測試)

全部用 `org.apache.thrift.o.b/a` 可讀 hook 抓到。對接目標為測試對象的真實帳號。

### 透過 ID / 透過行動條碼(連結/掃描)— 同一方法,union 區分
```
findContactBySearchIdOrTicketV3(FindContactBySearchIdOrTicketV3Request(
    identifier: union {
      searchId: "<LINE ID>"        // 透過 ID
      ticket:   "<ticket>"         // 透過行動條碼/連結:QR 內容 = https://line.me/ti/p/<ticket>
    }))
→ GetContactV3Response(targetUserMid, userType:USER, targetProfileDetail{profileName, picturePath, musicProfile})
   或 RejectedException(NOT_FOUND)
```
- 掃 QR、點 QR 連結、手動開 `line.me/ti/p/<ticket>` 都解析成同一個 ticket → 同一方法。
- 查到後按「Add」:
```
addFriendByMid(AddFriendByMidRequest(
    reqSeq, userMid:<目標 mid>,
    tracking:AddFriendTracking(reference:{"screen":"friendAdd:idSearch"|"friendAdd:qr", spec:"native"},
             trackingMetaV2: union { searchId:AddMetaBySearchId(searchId) | ticket:... })))
→ AddFriendByMidResponse()   // 成功
```

### 透過電話號碼
```
findContactByPhoneV3(FindContactByPhoneV3Request(phone:"<E.164,如 +886912345678>"))
→ GetContactV3Response(...)  或  RejectedException(NOT_FOUND)
```
- 號碼需 E.164(去掉本地前導 0)。
- **隱私**:若對方未開「允許以電話號碼被加入」,回 `NOT_FOUND`(實測如此)。查到後同樣用 `addFriendByMid`。

### 顯示自己的行動條碼(讓對方加我)
- 方法:`reissueUserTicket` / `getUserTicket`(`UserTicket` struct 在 `cb8/wp.java`:id, expirationTime, maxUseCount…)。
- 我的 QR 內容 = `https://line.me/ti/p/<我的 ticket id>`;對方掃它 → 走上面 ticket 分支。

## 3.7 E2EE 訊息收發(真實捕捉,1-on-1 互動測試)

1-on-1 聊天**預設 E2EE**(群組/Keep Memo 不加密)。真實流程:

### 發送(E2EE)
```
1. negotiateE2EEPublicKey(mid:<對方 mid>)
   → E2EENegotiationResult(allowedTypes:[...], publicKey:E2EEPublicKey(version:1, keyId, keyData:<32B Curve25519>))
2. 本機用自己的私鑰 + 對方公鑰做 ECDH → 共享密鑰,AES 加密明文 → chunks
3. sendMessage(seq, Message{to:對方mid, toType:USER, text:""(空),
      contentMetadata:{e2eeVersion:2}, sessionId, chunks:[...密文...]})  // 走 /C5 或 /ECA5 compact opcode 路徑
```
> sendMessage 新版走 **LINE 自訂 compact(數字 opcode)**,不經標準 `b("sendMessage")`,故不在可讀 hook 出現;但送出成功、且回音(SEND_MESSAGE op)在 sync 捕捉到。

### 接收 — 真實捕捉到對方回覆
```
sync(SyncRequest{lastRevision})
→ OperationResponse(operations:[
    Operation(revision:22, type:RECEIVE_MESSAGE(26), message:Message(
       from:<對方mid>, to:<我mid>, toType:USER, id:<MSG_ID>,
       createdTime, hasText:false, contentType:NONE,
       contentMetadata:{e2eeVersion=2}, sessionId:0,
       chunks:[c0,c1,c2,c3,c4]))   // ★ 明文不在 text,而是 5 段 E2EE 密文
  )])
```
- **驗證結論**:1-on-1 收發明文在 `chunks`(E2EE v2,Curve25519+AES),`text`/`hasText` 為空。`Message`/`Operation`/`SyncResponse` struct 與靜態完全一致、與 Go client 定義吻合。

### E2EE v2 加解密方案(反編譯確認:`h68/m.java` decrypt + `h68/d.java` key schedule)
```
shared  = X25519(myPriv, peerPub)                         // 32B ECDH (h68/d.i → curve25519)
salt    = chunks[0] (16B)
gcmKey  = SHA-256(shared ‖ salt ‖ "Key")                  // h68/d.f,32B AES-256 key
iv      = chunks[2] (12B)                                  // GCMParameterSpec(128, iv)
AAD     = to_mid(33) ‖ from_mid(33) ‖ senderKeyId(i32BE) ‖ receiverKeyId(i32BE)
          ‖ version(i32BE=2) ‖ contentType(i32BE)          // h68/m.java b(),82B,★非空
plain   = AES-256-GCM.Open(gcmKey, iv, chunks[1], AAD)     // tag 128-bit
明文本身是 JSON:{"text":"..."}(或 location/image 等)— 不是原始字串(h68/m.java line~133)
chunks  = [salt(16), ciphertext‖tag(N+16), iv(12), senderKeyId(4BE), receiverKeyId(4BE)]
```
- chunk[3]/[4] 是雙方 E2EE keyId(來自 `negotiateE2EEPublicKey` 的 `E2EEPublicKey.keyId` / 自己註冊的 `registerE2EEPublicKey`)。
- E2EE v1(舊)走 `AES/CBC/PKCS7` + 推導 IV(`SHA-256(shared‖salt‖"IV")` XOR 摺疊成 16B);v2 走上面的 GCM+AAD。
- Go client 已實作 v2(`line/e2ee.go`:`EncryptE2EEMessage`/`DecryptE2EEMessage` + `E2EEMeta` AAD),與此一致。
- 自己送出的訊息也以 `type:SEND_MESSAGE(25)` op 回到自己的 sync(多裝置同步)。

## 4. 待動態驗證(Frida 階段補)
- [ ] `loginZ` 的 password 欄位確切編碼(keynm 前綴格式、v3 token)。
- [ ] sendMessage 走 `/S4` 還是 `/C5`;compact 封裝的實際 byte layout。
- [ ] E2EE:`chunks` 加密細節(Curve25519 + AES-GCM?salt/iv 來源)、sessionId 取得。
- [ ] `X-Line-Application` / `X-LCS` 的實際值與簽章。
- [ ] logout 方法所在 service。

> 以上結構供 Go client 實作;動態階段只抓真實封包 bytes 做離線對照,不用主帳號連線。

## 5. 真實伺服器端到端驗證(已通過)

用拋棄帳號的 token,Go client 直接打真實 LINE gateway 驗證整個 stack:

- **實際 gateway**(從 `com_linecorp_legy_conn_info.json`):`legy-us.aws.line-apps.com:443`(http2/tls,主);`legy-backup.line-apps.com`(備)。`gw.line-apps.com` 是 GSLB 名稱、不直接解析。
- **不需 LEGY X-LCS 握手**:純 HTTPS/HTTP2 POST Thrift Compact 到 `/S4` 即可(X-LCS 只是標頭加密最佳化)。
- **認證**:`X-Line-Access` 要帶 **TokenV3 JWT accessToken**;legacy authToken(`uf…:…`)會回 Thrift exception `"Authentication Failed."`。
- Header:`X-Line-Access: <JWT>`、`X-Line-Application: ANDROID\t<ver>\tAndroid OS\t<osver>`、`x-lal: <locale>`、`Content-Type: application/x-thrift`。

### 實測結果
```
POST https://legy-us.aws.line-apps.com/S4   body = Compact(getProfile(syncReason:0))
X-Line-Access = JWT  → HTTP 200, Thrift REPLY getProfile,
                       Profile.mid = <SELF_MID>   ← Go 端完整解碼成功
X-Line-Access = authToken(legacy) → Thrift EXCEPTION "Authentication Failed."
```
→ Go 的 Compact 編碼被真實 LINE 接受並處理、回傳正確 Profile;協定 stack 端到端通過。
> 工具:`goclient/cmd/live-test`(token 由環境變數帶入,無硬編碼;僅對自己的拋棄帳號使用)。

---

## 6. Client 能力、token 取得、裝置綁定(FAQ)

### 6.1 Go framework 提供哪些認證模式?
| 模式 | 說明 | framework 現況 |
|---|---|---|
| **重用 token** | 直接帶既有的 access token(`X-Line-Access`)當成額外 client | ✅ **已端到端驗證**(`cmd/live-test` 對真實 gateway 打 getProfile 成功) |
| **次要裝置登入(QR)** | 主裝置掃 QR 授權子裝置 | ⚠️ **僅結構**(`LoginType.QRCODE=1`、`LoginRequest`/`LoginResult`);session-based QR 流程未串接 |
| **主裝置登入 / 帳號轉移** | 完整電話號碼註冊成為主裝置 | 📄 **僅文件**(§1、§3.5),程式未實作。**會登出其他裝置** |

> 要與現有帳號並存且不影響,用「重用 token」。主裝置完整登入會觸發帳號轉移、登出其他裝置。

### 6.2 「重用 token」的 token 怎麼取得?一定要 root 嗎?
- access token 存在「已登入的 LINE client」內。LINE 傳輸有 cert pinning(`libssl3line.so`),**純網路 MITM 抓不到**。
- 取得途徑:
  - **Frida hook 運行中的 LINE 行程**(本專案用的方式)→ 需**可 root 的裝置/模擬器**,或重打包的 debuggable APK。
  - 讀 app 私有儲存(`/data/data/jp.naver.line.android/`)→ 需 **root**。
  - ⇒ **重用「既有帳號」的 token 實務上需要 root**(或改機 client)。
- **免 root 的替代**:用你自己掌握的帳號**自己跑認證流程產生新 token**(電話註冊)。這是「全新主裝置登入」而非重用,**會登出該帳號其他裝置**。

### 6.3 `did`(device id)怎麼取得?
- `did` 是 TokenV3 **JWT access token 內的 claim** → base64url 解開 JWT payload,即見 `did`/`ctype`(ANDROID)/`cmode`(PRIMARY)。**有 token 就有 did**,不需額外 root。
- 或從 app 私有儲存讀(需 root);或**自己註冊**時由你產生 UDID 當 did,你自己擁有。

### 6.4 帳號安全摘要(對應常見三問)
- **移到 go framework 會重置帳號 / 遺失訊息?** 帳號不會重置(除非主動刪號)。1-on-1 聊天記錄是 E2EE、存各裝置本地、不在伺服器;重用 token / 次要登入 → 不遺失(新 client 只是看不到舊本地記錄);主裝置完整登入 → 登出舊裝置,舊訊息需「聊天記錄轉移 QR」才會帶走。
- **可與現有帳號同時登入?** 可以(重用同一 token 為並行 session,已實測)。注意 `/P4` 長輪詢若兩邊搶同一 revision 串流會互搶事件。
- **有平台綁定?** 程式本身純 Go、跨平台無綁定;但 token/session 綁 `did` + `ctype:ANDROID` + `cmode:PRIMARY`,重用 Android token 時 header 要宣告 ANDROID。

---

## 7. 實作 client — 參數來源與可複製範例(M0+)

本節寫給**無流量紀錄、無 Frida** 的第三方。每個參數都標註怎麼取得。見 [ROADMAP.zh-TW.md](../ROADMAP.zh-TW.md)。

### 7.1 來源模型
每個欄位屬於:**const**(固定值)、**client-gen**(你產生,給規則/格式)、**server**(前一個呼叫回傳,標明呼叫)、**derive**(由其他值推導,給公式)。

### 7.2 傳輸 header(每個 Thrift 請求)
| header | 來源 | 值 / 規則 |
|---|---|---|
| `X-Line-Access` | server(登入/token 流程)或重用 | **TokenV3 JWT accessToken**(非 legacy `authToken`,後者會被回 `Authentication Failed.`)。 |
| `X-Line-Application` | const(每個 build) | TAB 分隔 `clientType\tappVersion\tosName\tosVersion`,如 `ANDROID\t26.11.0\tAndroid OS\t15`。`clientType` 要對齊 token 的 `ctype`。 |
| `x-lal` | client-gen | accept-language,如 `en_US`、`zh-Hant_TW`。 |
| `Content-Type` | const | `application/x-thrift`。 |
| `User-Agent` | const | `Line/<appVersion>`。 |
| `Accept-Encoding` | const | `gzip, deflate`。 |

`X-LCS`/`X-LHM`/`X-LPV` 對純 HTTPS/HTTP2 POST **非必要**(只是 LEGY header 加密最佳化,§5 已證)。

### 7.3 身分值
| 值 | 來源 | 說明 |
|---|---|---|
| `accessToken` | server / 重用 | JWT;payload 含 `ctype`(ANDROID)、`cmode`(PRIMARY)、`did`、`sub`(=mid)。base64url 解中段即見——**有 token 就有 `did` 和自己的 mid**。 |
| `did`(device id) | client-gen(註冊時)/ 從 token 讀 | 註冊時產生一次、帳號綁定之;重用 token 時固定(`did` claim)。 |
| `reqSeq` / 訊息 `seq` | client-gen | 每個 client 從 1 遞增的整數。 |
| `mid` | server | 自己的 mid = token 的 `sub`;對方 mid 來自聯絡人查詢(§3.6)。 |

### 7.4 可複製範例 — getProfile(只讀,M0 呼叫)
```
POST https://legy-us.aws.line-apps.com/S4
X-Line-Access: <TokenV3 JWT accessToken>
X-Line-Application: ANDROID<TAB>26.11.0<TAB>Android OS<TAB>15
x-lal: en_US
Content-Type: application/x-thrift
User-Agent: Line/26.11.0

body(Thrift Compact,hex):
  8221010a67657450726f66696c65150000
  ├ 82            protocol id 0x82
  ├ 21            messageType=CALL(1) + version
  ├ 01            seq = 1(reqSeq,client-gen)
  ├ 0a            方法名長度 = 10
  ├ 67...65       "getProfile"
  ├ 15            field header:type I32,id delta +1 → field 1 = syncReason
  ├ 00            zigzag varint 0 → syncReason = 0
  └ 00            field STOP

→ HTTP 200,Thrift Compact REPLY "getProfile":
    getProfile_result{ 0: Profile }                 // field 0 = 成功結構
    Profile{ 1: mid(string)=<你的 mid>, 22: displayName, ... }  // cb8/g7.java
```
用 `line.NewClient(accessToken).GetProfile(ctx)` 重現,回 `Profile.Mid`。若得
`Authentication Failed.`,表示你送的是 legacy `authToken` 而非 TokenV3 `accessToken`(§5)。
