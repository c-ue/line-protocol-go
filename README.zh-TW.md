# line-protocol-go

一套從零建立、附完整文件的 **LINE 通訊協定 Go framework 與逆向工程參考**(Thrift
Compact / LEGY 傳輸 / TokenV3 認證 / E2EE v2),以 LINE **26.11.0**
(`jp.naver.line.android`)靜態反編譯 + 動態 Frida 捕捉而成。供互通性與安全研究。

> English: [README.md](README.md)

> 這是**公開** repo,**不含** LINE 二進位、**不含** 任何真實帳號 token、**不含**
> 個資——只有協定文件、去識別化流量樣本與原創程式碼。原始捕捉與未去識別化的
> lab 筆記放在另一個**私有** repo(見下方「相關連結」)。

## 內容

| 路徑 | 說明 |
|---|---|
| `docs/LINE-protocol.md` | 完整協定文件(英文,主語):傳輸(Thrift Compact 0x82 over LEGY)、登入(TokenV3)、收發、加好友、E2EE v2——含確切 Thrift struct 與 field ID。**FAQ**(§6)說明認證模式、token 取得與 root、裝置綁定。 |
| `docs/LINE-protocol.zh-TW.md` | 同一份文件的繁體中文版。 |
| `goclient/` | Go module(`github.com/jesse/lineclient`):Thrift Compact 結構、E2EE v2 加解密、gated HTTP transport scaffold、離線驗證工具。 |
| `traffic-samples/` | **去識別化**的明文 Thrift 樣本(所有 id/token/PII 以 placeholder 取代)。 |
| `tools/frida-hooks/` | 捕捉明文用的 Frida tap(`thrift-tap.js` hook `org.apache.thrift.o.b/a`;`run-tap.py` 驅動)。`thrift-fields.sh` 從反編譯源碼 dump struct 的 field ID。 |
| `apk-info/APK-INFO.md` | APK 版本、各 split 的 SHA-256、native lib 對照、以及自行取得方式。**刻意不含 APK 二進位**(著作權)。 |

## 一段話講協定

LINE 用 **Apache Thrift Compact Protocol(id `0x82`)**,跑在 **LEGY** 傳輸上
(`com.linecorp.legy`,HTTPS,改過的 cert-pinned BoringSSL `libssl3line`)。端點:
`/S4`(TalkService)、`/C5`(compact sendMessage)、`/ECA5`(E2EE)、`/P4`(70 分鐘
收訊長輪詢)、`/api/v4p/rs`(認證)。認證 header 是 `X-Line-Access`(TokenV3 JWT
accessToken)。現行登入為 session-based:`openSession → authSessionId →
lookupAvailableEap → 電話 PIN / 社群 → registerPrimaryUsingPhoneWithTokenV3`。
1-on-1 聊天**預設 E2EE**(X25519 ECDH + AES-256-GCM;明文放在 `Message.chunks`,
不在 `Message.text`)。

## Go client

```bash
cd goclient
go build ./...
go test ./line/
go run ./cmd/offline-validate   # Message/sendMessage/sync Compact round-trip
go run ./cmd/validate-ext       # 加好友結構 + E2EE v2 加解密 round-trip
```

- `line/structs.go` — Message、sendMessage、Sync/Operation、Login/RSAKey。
- `line/friends.go` — `findContactBySearchIdOrTicketV3`(union:searchId | ticket)、`addFriendByMid`、`findContactByPhoneV3`、`UserTicket`。
- `line/e2ee.go` — E2EE v2:`EncryptE2EEMessage` / `DecryptE2EEMessage`(X25519 + AES-GCM,AAD = `to‖from‖keyIds‖version‖contentType`,已對照 app 自身的 `h68/m.java` 解密器驗證)。
- `line/transport.go` — HTTP transport **scaffold,刻意未串接**(回 `ErrTransportNotWired`);真實伺服器呼叫是另一個 operator-gated 步驟。

Compact wire format 與 app byte-for-byte 一致(同一套 `apache/thrift`
TCompactProtocol + 從反編譯 struct 取出的 field ID)。

### 認證模式(實際實作程度)——詳見 `docs/LINE-protocol.md` §6

| 模式 | 現況 |
|---|---|
| 重用 token(帶既有 access token) | ✅ 已端到端驗證 |
| 次要裝置登入(QR) | ⚠️ 僅結構,流程未串接 |
| 主裝置登入 / 帳號轉移 | 📄 僅文件(會登出其他裝置) |

取得可重用的 token 實務上需 **root**(Frida hook 運行中的 LINE,或讀 app 私有儲存);
免 root 的替代是用你自己的電話註冊產生新 token。`did` 是 JWT accessToken 內的
claim(不需額外 root)。完整細節與帳號安全說明見 §6.4。

## 相關連結

- **私有 lab repo**(`line-protocol-lab`):原始捕捉、未去識別化筆記、APK 二進位、
  動態分析工作集。需授權存取。
  <!-- TODO: 建好私有 repo 後把 URL 貼在這 -->

## 法律與倫理

- 本專案為獨立逆向工程,用於**互通性與安全研究**,不含、不散布、不衍生自 LINE 的
  原始碼或二進位。請自行從你掌握的裝置取得 APK。
- 以非官方 client 連 LINE 伺服器可能違反 LINE 服務條款,並可能導致帳號被封。
  自測只用**你自己的拋棄帳號**,絕不用他人帳號。
- 此處所有樣本皆取自拋棄帳號且已去識別化;請勿提交真實 token、mid、電話或他人資料。
- 「LINE」為 LY Corporation 商標。本專案與 LY Corporation / LINE 無任何關聯或背書。

## 目標版本

LINE **26.11.0**(versionCode 261100124),arm64-v8a。Thrift field ID 與端點路徑
會隨版本漂移——用 `tools/thrift-fields.sh` 對照對應的反編譯版本重新抽取。
