# Roadmap — 補完 LINE 協定 Go framework

目標:補足**所有**缺口,讓專案成為能端到端運作的 LINE client,**並且**是一份「無流量
紀錄、無 Frida 的第三方也能照著實作」的文件。里程碑依**帳號/電話封鎖風險**由低到高排序;
每個里程碑同時交付程式與「讓該 flow 能被第三方使用」的文件。

English: [ROADMAP.md](ROADMAP.md)

## A. 貫穿原則

### A1. 帳號/電話封鎖風險守則
- 只用拋棄帳號、主帳號永不碰;每個號碼/帳號視為可燒毀。
- **能重用 token 就不重新登入**——重用 footprint 最低;註冊/轉移被重點監控且燒號碼。
- 裝置指紋(`did`/`X-Line-Application`/`x-lal`)對齊被擷取 token 的那台。
- 全程 rate-limit + 類人延遲 + kill-switch;收發先對 Keep Memo(自己)再對第二拋棄帳號,不碰真人。
- 長輪詢不與真 app 搶同一帳號。

### A2. 文件自足性標準(強制套用到每個欄位)
每個 struct 欄位都要標「**來源分類**」:
- `const` 常數 → 給確切值
- `client-gen` client 產生 → 給產生規則/格式/長度/編碼
- `server` server 回傳 → 標明哪個呼叫回的
- `derive` 衍生 → 給確切推導公式

### A3. 每個 flow 的文件單元(每個里程碑 DoD 的一部分)
1. 方法名 + 端點 + HTTP method
2. struct 全欄位表(id / type / 來源分類 / 格式 / 範例值)
3. 前置呼叫與狀態依賴
4. **一份完整可複製範例**:URL + 全部 header 真實值 + body hex + 解碼回應
5. 可能的 exception 代碼
6. 版本註記(26.11.0;欄位 id 會漂移)

## B. 里程碑(風險由低到高;每個同時交付 程式 + 文件)

### M0 — Client 骨架 + 接線 transport(風險 ≈ 0)
- **程式**:`Client` 物件(token/headers/`did`/seq/`http.Client`);`Transport.Do()` 接真實 HTTPS POST;`Client.GetProfile()` 收編 live-test。
- **補缺口**:`X-Line-Application` 確切 tab 格式與每欄意義、必填/選填 header 清單、`did` 格式與產生規則(`client-gen`)。
- **文件**:第一份「參數來源模型」章節 + getProfile 完整可複製範例。
- **DoD**:`GetProfile()` 回正確 Profile;doc 有 header 建構表 + 一份 end-to-end 範例。token 來源:Frida 從拋棄帳號萃取(零註冊)。

### M1 — 最小端到端收發迴圈 ⭐(風險:低)
- **程式**:`/P4` 長輪詢 `sync()` 迴圈 + `lastRevision` 續取 + op 分派 + `chunks` E2EE 解密;`negotiateE2EEPublicKey`/`registerE2EEPublicKey`;`sendMessage` 先走 `/S4`,先發 Keep Memo → 再發第二拋棄帳號。
- **補缺口**:**逆 `/C5` compact-opcode 框架**(若 `/S4` 發送被拒);`senderKeyId`/`receiverKeyId`/`nonce`/`sessionId`/`reqSeq` 的來源分類。
- **文件**:sendMessage(含 E2EE 打包)、sync(含解密)、negotiate/register E2EE 各一 flow 單元 + 範例;若逆了 `/C5`,補其 wire format 專節。
- **DoD**:Go 送訊息→sync 收回→解密出明文;這四個 flow 文件達第三方可照做。

### M2 — Session 維持 / 韌性(風險:低–中)
- **程式**:token refresh(`issueV3TokenForPrimary→TokenV3`,`durationUntilRefreshInSec` 前刷新);長輪詢重連 + backoff + 70 分鐘 hold;401→刷新/重認證;seq 管理。
- **補缺口**:`TokenV3` 全欄位來源(`accessToken`/`refreshToken`/`loginSessionId`);refresh 前置狀態。
- **文件**:token lifecycle 專章(含「無 Frida 怎麼維持 token」)+ refresh 範例。
- **DoD**:掛機超過 token 壽命自動續命;斷網自動重連收訊;doc 完整描述 token 生命週期。

### M3 — 完整登入流程(風險:**高**;排在收發已穩之後)
- **M3a 先(中風險,無註冊、不燒號碼)**:QR 次要裝置登入 `createSession→createQrCodeForSecure→checkQrCodeVerified→createPinCode/verifyPinCode→verifyCertificate/loginV2→token`。取得新 token 的首選。
- **M3b 後(高風險,SMS/reCAPTCHA/燒號碼)**:電話登入/轉移 `openSession→…→verifyPhonePinCode→verifyAccountUsingHashedPwd→registerPrimaryUsingPhoneWithTokenV3→TokenV3`。單號碼、一氣呵成避 session timeout、reCAPTCHA 人工、絕不量產。
- **補缺口**:**無 Frida 的 bootstrap 在此解決**——完整登入變成光看文件就能實作;`getPasswordHashingParametersForPwdVerif` 的 hash 推導;RSA 憑證編碼(legacy);auth exception 代碼目錄(`INVALID_CONTEXT`/`HUMAN_VERIFICATION_REQUIRED`/「already in use」…)。
- **文件**:兩條登入路徑各一套完整 flow 單元 + 範例 + exception 目錄;取得 token 的三途徑(重用/QR/電話)。
- **DoD**:第三方無擷取、無 Frida,照文件能自己取得合法 token 並走 M1 收發。

### M4 — 登出 + 生命週期收尾(風險:低)
- **程式 + 補缺口**:靜態逆出 `logout()` 所在 service(現為 TODO),實作;乾淨 teardown。
- **文件**:logout flow 單元 + 範例。
- **DoD**:登入→收發→登出 全生命週期可跑且文件齊。

### M5 — 加好友 + 其餘訊息功能(風險:中;重度限速、排後)
- **程式**:接線加好友(by id/phone/ticket);typing、已讀、媒體(contentType/貼圖/圖片)。
- **補缺口**:`ticket`/`searchId` union 輸入來源、`AddFriendTracking.reference` 格式;媒體 `contentMetadata`/`contentPreview`。
- **文件**:各 flow 單元 + 範例;隱私行為(電話加好友 `NOT_FOUND`)。
- **DoD**:只對自己同意的帳號測、硬限速;文件齊。

### M6 — 總收尾
- EN+ZH 文件同步、版本漂移指引、`tools/thrift-fields.sh` 重抽流程;當 M1–M5 文件單元齊,README 定位從「欄位參考」升級為「第三方可實作規格」。

## C. 橫切:帳號安全 harness(M0 建,全程用)
拋棄帳號白名單守衛、全域 rate limiter、kill-switch、請求日誌、dry-run 模式、拋棄號碼/帳號池。
