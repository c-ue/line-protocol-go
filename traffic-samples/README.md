# Traffic samples (SANITIZED)

Plaintext Thrift traces captured with the Frida tap in `tools/frida-hooks/`
(hooking `org.apache.thrift.o.b/a` — the TServiceClient send/recv) on a
**throwaway account** on a disposable rootable emulator.

All real identifiers and secrets are redacted to placeholders:
`<SELF_MID> <PEER_MID> <MID> <PEER_NAME> <PEER_LINE_ID> <TICKET> <PHONE>
<AUTH_TOKEN> <JWT> <AUTH_SESSION_ID> <UDID> <SMS_CODE> <PICTURE_PATH>
<E2EE_KEY_BYTES>`. No live tokens, account ids, phone numbers, or personal
profile data are present. These show protocol **shape**, not real credentials.

- `01-login-flow` — openSession → authSessionId → EAP → phone verify → registerPrimaryUsingPhoneWithTokenV3 (TokenV3) → registerE2EEPublicKey
- `02-sync-receive` — `sync` returning Operations (SEND_MESSAGE / RECEIVE_MESSAGE)
- `03-friend-add` — add by ID / QR ticket (`findContactBySearchIdOrTicketV3`), by phone (`findContactByPhoneV3`), `addFriendByMid`
- `04-e2ee-messaging` — `negotiateE2EEPublicKey` + a RECEIVE_MESSAGE whose plaintext is in encrypted `chunks` (E2EE v2)
