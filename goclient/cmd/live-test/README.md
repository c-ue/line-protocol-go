# live-test (real-server probe)

Sends a read-only `getProfile` to the real LINE gateway to validate the
transport + auth + Thrift Compact stack end-to-end.

**Use only with a disposable account you own.** Tokens come from the
environment — nothing is hardcoded:

```bash
export LINE_ACCESS_TOKEN='<TokenV3 JWT access token>'   # from your own capture
export LINE_AUTH_TOKEN='<legacy authToken, optional>'
go run ./cmd/live-test
```

Gateway `legy-us.aws.line-apps.com` and headers are from `docs/LINE-protocol.md §5`.
