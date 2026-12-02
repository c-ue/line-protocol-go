package line

// client.go — M0: the wired LINE client.
//
// This is the real-server client the framework was missing. It holds the auth
// token + device identity, builds the exact headers the official app sends, and
// POSTs Thrift Compact bodies to the LEGY gateway. getProfile is the first wired
// call (read-only, lowest ban risk). See ROADMAP.md.
//
// ACCOUNT SAFETY: use only against a throwaway account you own, with a token you
// extracted from that account. Reuse-token has the lowest footprint; do not point
// this at anyone else's account.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
	"encoding/base64"
	"encoding/json"
	"strings"

	"github.com/apache/thrift/lib/go/thrift"
)

// DefaultGateway is the real LEGY gateway (from com_linecorp_legy_conn_info.json).
// Resolved dynamically by the app; this is the primary US endpoint we validated.
const DefaultGateway = "https://legy-us.aws.line-apps.com"

// AppHeader is the X-Line-Application value: TAB-separated
//   <clientType>\t<appVersion>\t<osName>\t<osVersion>
// clientType is ANDROID/IOS/…; it must match the ctype in the access token.
func AppHeader(clientType, appVersion, osName, osVersion string) string {
	return clientType + "\t" + appVersion + "\t" + osName + "\t" + osVersion
}

// DefaultAppHeader matches the analyzed build (LINE 26.11.0 on Android 15).
var DefaultAppHeader = AppHeader("ANDROID", "26.11.0", "Android OS", "15")

// Client is a wired LINE Thrift client. Construct with NewClient.
type Client struct {
	Gateway     string       // LEGY gateway base URL
	AccessToken string       // X-Line-Access: TokenV3 JWT accessToken (NOT the legacy authToken)
	Application string       // X-Line-Application
	AcceptLang  string       // x-lal, e.g. "en_US"
	DeviceID    string       // did — bound to the token; sent as X-Line-Mid is NOT this (see docs)
	HTTP        *http.Client // override for timeouts/proxies
	seq         int32        // client-incremented request sequence (reqSeq)
	e2eePriv    []byte       // this client's registered E2EE private key (SetupE2EE)
	e2eePub     []byte
	e2eeKeyID   int32
}

// NewClient builds a client from an access token. Options tweak the rest.
func NewClient(accessToken string, opts ...Option) *Client {
	c := &Client{
		Gateway:     DefaultGateway,
		AccessToken: accessToken,
		Application: DefaultAppHeader,
		AcceptLang:  "en_US",
		HTTP:        &http.Client{Timeout: 30 * time.Second},
	}
	for _, o := range opts {
		o(c)
	}
	return c
}

// Option configures a Client.
type Option func(*Client)

func WithGateway(g string) Option    { return func(c *Client) { c.Gateway = g } }
func WithAcceptLang(l string) Option { return func(c *Client) { c.AcceptLang = l } }
func WithApplication(a string) Option { return func(c *Client) { c.Application = a } }
func WithDeviceID(d string) Option   { return func(c *Client) { c.DeviceID = d } }
func WithHTTPClient(h *http.Client) Option { return func(c *Client) { c.HTTP = h } }

// NextSeq returns the next client request sequence (reqSeq), starting at 1.
func (c *Client) NextSeq() int32 { c.seq++; return c.seq }

// call encodes args as a Compact CALL, POSTs to path, and returns the raw reply
// bytes (a Compact REPLY or EXCEPTION). It is the single wired egress point.
func (c *Client) call(ctx context.Context, path, method string, args thriftStruct) ([]byte, error) {
	buf, p := NewCompactBuffer()
	if err := p.WriteMessageBegin(ctx, method, thrift.CALL, c.NextSeq()); err != nil {
		return nil, err
	}
	if err := args.Write(ctx, p); err != nil {
		return nil, err
	}
	if err := p.WriteMessageEnd(ctx); err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Gateway+path, bytes.NewReader(buf.Bytes()))
	if err != nil {
		return nil, err
	}
	c.setHeaders(req)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return body, fmt.Errorf("line: HTTP %d for %s %s", resp.StatusCode, method, path)
	}
	return body, nil
}

// setHeaders attaches the exact header set the app sends on a Thrift request.
func (c *Client) setHeaders(req *http.Request) {
	req.Header.Set(HeaderAccess, c.AccessToken)        // X-Line-Access: JWT accessToken
	req.Header.Set(HeaderApplication, c.Application)   // X-Line-Application
	req.Header.Set(HeaderAcceptLang, c.AcceptLang)     // x-lal
	req.Header.Set("Content-Type", "application/x-thrift")
	req.Header.Set("User-Agent", "Line/26.11.0")
	req.Header.Set("Accept-Encoding", "gzip, deflate")
}

// Profile is getProfile's success value (cb8/g7.java), trimmed to the fields we read.
type Profile struct {
	Mid         string // 1
	DisplayName string // 22
}

func (pr *Profile) Read(ctx context.Context, p thrift.TProtocol) error {
	return readStruct(ctx, p, func(id int16, typ thrift.TType) (bool, error) {
		var err error
		switch id {
		case 1:
			pr.Mid, err = p.ReadString(ctx)
		case 22:
			pr.DisplayName, err = p.ReadString(ctx)
		default:
			return false, nil
		}
		return true, err
	})
}

// getProfileArgs is getProfile(1: i32 syncReason).
type getProfileArgs struct{ SyncReason int32 }

func (a *getProfileArgs) Write(ctx context.Context, p thrift.TProtocol) error {
	if err := p.WriteStructBegin(ctx, "getProfile_args"); err != nil {
		return err
	}
	w := fieldWriter{ctx: ctx, p: p}
	w.i32(1, a.SyncReason)
	if w.err != nil {
		return w.err
	}
	if err := p.WriteFieldStop(ctx); err != nil {
		return err
	}
	return p.WriteStructEnd(ctx)
}

// GetProfile calls TalkService.getProfile over /S4 — the first wired, read-only
// call. Returns the authenticated account's own Profile, proving token+transport.
func (c *Client) GetProfile(ctx context.Context) (*Profile, error) {
	body, err := c.call(ctx, PathNormal, "getProfile", &getProfileArgs{SyncReason: 0})
	if err != nil && len(body) == 0 {
		return nil, err
	}
	rbuf := thrift.NewTMemoryBuffer()
	rbuf.Write(body)
	rp := thrift.NewTCompactProtocolConf(rbuf, &thrift.TConfiguration{})
	name, mtype, _, err := rp.ReadMessageBegin(ctx)
	if err != nil {
		return nil, fmt.Errorf("line: reply is not Thrift Compact (%v); body head: %x", err, head(body))
	}
	if mtype == thrift.EXCEPTION {
		return nil, fmt.Errorf("line: server EXCEPTION on %s: %s", name, readException(ctx, rp))
	}
	// getProfile_result: field 0 = Profile.
	if _, err := rp.ReadStructBegin(ctx); err != nil {
		return nil, err
	}
	_, ftyp, fid, err := rp.ReadFieldBegin(ctx)
	if err != nil {
		return nil, err
	}
	if ftyp != thrift.STRUCT || fid != 0 {
		return nil, fmt.Errorf("line: getProfile returned no success struct (field %d type %d)", fid, ftyp)
	}
	pr := &Profile{}
	if err := pr.Read(ctx, rp); err != nil {
		return nil, err
	}
	return pr, nil
}

// readException reads a Thrift exception struct's first string field as its message.
func readException(ctx context.Context, p thrift.TProtocol) string {
	if _, err := p.ReadStructBegin(ctx); err != nil {
		return "<unreadable>"
	}
	msg := ""
	for {
		_, ftyp, _, err := p.ReadFieldBegin(ctx)
		if err != nil || ftyp == thrift.STOP {
			break
		}
		if ftyp == thrift.STRING && msg == "" {
			msg, _ = p.ReadString(ctx)
		} else {
			_ = p.Skip(ctx, ftyp)
		}
		_ = p.ReadFieldEnd(ctx)
	}
	if msg == "" {
		return "<no message>"
	}
	return msg
}

func head(b []byte) []byte {
	if len(b) > 48 {
		return b[:48]
	}
	return b
}

// --- generic reply decoding (M1) ---------------------------------------------

// replyReader is any struct that can decode itself from a Compact protocol.
type replyReader interface {
	Read(ctx context.Context, p thrift.TProtocol) error
}

// callInto POSTs args and decodes the reply's success value (field 0) into out.
// It returns a typed error for a Thrift EXCEPTION reply.
func (c *Client) callInto(ctx context.Context, path, method string, args thriftStruct, out replyReader) error {
	body, err := c.call(ctx, path, method, args)
	if err != nil && len(body) == 0 {
		return err
	}
	rbuf := thrift.NewTMemoryBuffer()
	rbuf.Write(body)
	rp := thrift.NewTCompactProtocolConf(rbuf, &thrift.TConfiguration{})
	name, mtype, _, err := rp.ReadMessageBegin(ctx)
	if err != nil {
		return fmt.Errorf("line: reply not Thrift Compact (%v); head: %x", err, head(body))
	}
	if mtype == thrift.EXCEPTION {
		msg := readException(ctx, rp)
		if isAuthReason(msg) {
			return fmt.Errorf("%w: %s", ErrAuth, msg)
		}
		return fmt.Errorf("line: server EXCEPTION on %s: %s", name, msg)
	}
	if _, err := rp.ReadStructBegin(ctx); err != nil {
		return err
	}
	_, ftyp, fid, err := rp.ReadFieldBegin(ctx)
	if err != nil {
		return err
	}
	if ftyp == thrift.STOP {
		return nil // void / empty result
	}
	if fid != 0 {
		// field 1+ on a non-exception reply is a declared exception struct.
		if ftyp == thrift.STRUCT {
			code, reason := readTalkException(ctx, rp)
			if isAuthReason(reason) {
				return fmt.Errorf("%w: code=%d %s", ErrAuth, code, reason)
			}
			return fmt.Errorf("line: %s exception (field %d): code=%d %q", name, fid, code, reason)
		}
		return fmt.Errorf("line: %s returned exception field %d", name, fid)
	}
	return out.Read(ctx, rp)
}

// Sync calls TalkService.sync(SyncRequest) -> SyncResponse over /S4. It fetches
// the next batch of operations since req.LastRevision. This is the receive side;
// drive it in a loop (see ReceiveLoop) advancing LastRevision = max(op.Revision).
func (c *Client) Sync(ctx context.Context, req *SyncRequest) (*SyncResponse, error) {
	if req.Count == 0 {
		req.Count = 100
	}
	out := &SyncResponse{}
	if err := c.callInto(ctx, PathNormal, "sync", &syncArgs{Request: req}, out); err != nil {
		return nil, err
	}
	return out, nil
}

// syncArgs is sync(1: SyncRequest request).
type syncArgs struct{ Request *SyncRequest }

func (a *syncArgs) Write(ctx context.Context, p thrift.TProtocol) error {
	if err := p.WriteStructBegin(ctx, "sync_args"); err != nil {
		return err
	}
	w := fieldWriter{ctx: ctx, p: p}
	w.structField(1, a.Request)
	if w.err != nil {
		return w.err
	}
	if err := p.WriteFieldStop(ctx); err != nil {
		return err
	}
	return p.WriteStructEnd(ctx)
}

// CurrentRevision bootstraps the receive loop: a sync at revision 0 returns a
// FullSyncResponse whose revision is the current global revision to resume from.
func (c *Client) CurrentRevision(ctx context.Context) (int64, error) {
	resp, err := c.Sync(ctx, &SyncRequest{LastRevision: 0, Count: 1})
	if err != nil {
		return 0, err
	}
	if resp.FullSyncResponse != nil {
		return resp.FullSyncResponse.Revision, nil
	}
	// Already incremental: advance past any ops returned.
	rev := int64(0)
	if resp.OperationResponse != nil {
		for _, op := range resp.OperationResponse.Operations {
			if op.Revision > rev {
				rev = op.Revision
			}
		}
	}
	return rev, nil
}

// ReceiveLoop polls sync from startRev and calls onOp for each operation,
// advancing the revision. It returns when ctx is cancelled or sync errors.
// NOTE: this uses /S4 (immediate); for a production long-hold receiver switch the
// path to /P4 (70-min long-poll) — same request shape. Account-safety: run only
// against a throwaway you own and do not also poll with the real app (contention).
func (c *Client) ReceiveLoop(ctx context.Context, startRev int64, onOp func(*Operation)) error {
	rev := startRev
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		resp, err := c.Sync(ctx, &SyncRequest{LastRevision: rev, Count: 100})
		if err != nil {
			return err
		}
		if resp.FullSyncResponse != nil {
			rev = resp.FullSyncResponse.Revision
			continue
		}
		if resp.OperationResponse == nil {
			continue
		}
		for _, op := range resp.OperationResponse.Operations {
			onOp(op)
			if op.Revision > rev {
				rev = op.Revision
			}
		}
		if !resp.OperationResponse.HasMoreOps {
			// No more right now; a /P4 implementation would long-hold here.
			return nil
		}
	}
}

// SendMessage sends a plaintext message to `to` (a mid) over /S4 and returns the
// server's Message (with assigned id/createdTime). For 1-on-1 E2EE chats the text
// must instead be encrypted into chunks (see SendE2EEMessage, M1 E2EE). Keep Memo
// (self) and groups are NOT E2EE, so plaintext works there.
// Account-safety: throwaway accounts only; test against Keep Memo first.
func (c *Client) SendMessage(ctx context.Context, to, text string) (*Message, error) {
	msg := &Message{To: to, ToType: MIDUser, Text: text, ContentType: ContentNone}
	args := &SendMessageArgs{Seq: c.NextSeq(), Message: msg}
	out := &Message{}
	if err := c.callInto(ctx, PathNormal, "sendMessage", args, out); err != nil {
		return nil, err
	}
	return out, nil
}

// --- E2EE key management (M1) ------------------------------------------------

// registerE2EEArgs: registerE2EEPublicKey(1: i32 reqSeq, 2: E2EEPublicKey publicKey).
type registerE2EEArgs struct {
	ReqSeq    int32
	PublicKey *E2EEPublicKey
}

func (a *registerE2EEArgs) Write(ctx context.Context, p thrift.TProtocol) error {
	if err := p.WriteStructBegin(ctx, "registerE2EEPublicKey_args"); err != nil {
		return err
	}
	w := fieldWriter{ctx: ctx, p: p}
	w.i32(1, a.ReqSeq)
	w.structField(2, a.PublicKey)
	if w.err != nil {
		return w.err
	}
	if err := p.WriteFieldStop(ctx); err != nil {
		return err
	}
	return p.WriteStructEnd(ctx)
}

// RegisterE2EEPublicKey registers an X25519 public key (32 bytes) for this account
// and returns the registered key with its server-assigned keyId. Side effect: adds
// an E2EE key to the account — throwaway accounts only.
func (c *Client) RegisterE2EEPublicKey(ctx context.Context, pub []byte) (*E2EEPublicKey, error) {
	args := &registerE2EEArgs{
		ReqSeq:    c.NextSeq(),
		PublicKey: &E2EEPublicKey{Version: 1, KeyData: pub},
	}
	out := &E2EEPublicKey{}
	if err := c.callInto(ctx, PathNormal, "registerE2EEPublicKey", args, out); err != nil {
		return nil, err
	}
	return out, nil
}

// negotiateE2EEArgs: negotiateE2EEPublicKey(2: string mid).
type negotiateE2EEArgs struct{ Mid string }

func (a *negotiateE2EEArgs) Write(ctx context.Context, p thrift.TProtocol) error {
	if err := p.WriteStructBegin(ctx, "negotiateE2EEPublicKey_args"); err != nil {
		return err
	}
	w := fieldWriter{ctx: ctx, p: p}
	w.str(2, a.Mid)
	if w.err != nil {
		return w.err
	}
	if err := p.WriteFieldStop(ctx); err != nil {
		return err
	}
	return p.WriteStructEnd(ctx)
}

// NegotiateE2EEPublicKey fetches the peer's current E2EE public key + keyId.
func (c *Client) NegotiateE2EEPublicKey(ctx context.Context, mid string) (*E2EENegotiationResult, error) {
	out := &E2EENegotiationResult{}
	if err := c.callInto(ctx, PathNormal, "negotiateE2EEPublicKey", &negotiateE2EEArgs{Mid: mid}, out); err != nil {
		return nil, err
	}
	return out, nil
}

// --- E2EE messaging (M1) -----------------------------------------------------

// e2eeState holds this client's registered E2EE identity (set by SetupE2EE).
type e2eeState struct {
	priv  []byte
	pub   []byte
	keyID int32
}

var _ = e2eeState{}

// SetupE2EE generates an X25519 keypair, registers it, and stores it on the
// Client for subsequent E2EE sends. Returns the assigned keyId. Side effect:
// registers an E2EE key on the account — throwaway accounts only.
func (c *Client) SetupE2EE(ctx context.Context) (int32, error) {
	priv, pub, err := GenerateE2EEKeyPair()
	if err != nil {
		return 0, err
	}
	reg, err := c.RegisterE2EEPublicKey(ctx, pub)
	if err != nil {
		return 0, err
	}
	c.e2eePriv, c.e2eePub, c.e2eeKeyID = priv, pub, reg.KeyID
	return reg.KeyID, nil
}

// SelfMid returns the account's own mid from the access token's `sub` claim.
func (c *Client) SelfMid() (string, error) { return jwtSub(c.AccessToken) }

// SendE2EEMessage encrypts text for `to` and sends it as an E2EE message.
// Requires SetupE2EE first. Tries /S4 sendMessage with chunks; 1-on-1 requires
// this (plain text is rejected with "can not send using plain mode").
func (c *Client) SendE2EEMessage(ctx context.Context, to, text string) (*Message, error) {
	if c.e2eeKeyID == 0 {
		return nil, fmt.Errorf("line: call SetupE2EE first")
	}
	self, err := c.SelfMid()
	if err != nil {
		return nil, err
	}
	neg, err := c.NegotiateE2EEPublicKey(ctx, to)
	if err != nil {
		return nil, err
	}
	if neg.PublicKey == nil {
		return nil, fmt.Errorf("line: no E2EE public key for %s", to)
	}
	meta := E2EEMeta{
		FromMid:       self,
		ToMid:         to,
		SenderKeyID:   c.e2eeKeyID,
		ReceiverKeyID: neg.PublicKey.KeyID,
		Version:       2,
		ContentType:   0,
	}
	payload := []byte(fmt.Sprintf(`{"text":%q}`, text))
	chunks, err := EncryptE2EEMessage(payload, c.e2eePriv, neg.PublicKey.KeyData, meta)
	if err != nil {
		return nil, err
	}
	msg := &Message{
		To:              to,
		ToType:          MIDUser,
		ContentType:     ContentNone,
		ContentMetadata: map[string]string{"e2eeVersion": "2", "e2eeFlag": "true"},
		Chunks:          chunks,
	}
	args := &SendMessageArgs{Seq: c.NextSeq(), Message: msg}
	out := &Message{}
	if err := c.callInto(ctx, PathNormal, "sendMessage", args, out); err != nil {
		return nil, err
	}
	return out, nil
}

// jwtSub extracts the `sub` (mid) claim from a JWT without verifying the signature.
func jwtSub(token string) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return "", fmt.Errorf("line: not a JWT access token")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", err
	}
	var claims struct {
		Aid string `json:"aid"` // TokenV3: the account id == the user's mid
		Sub string `json:"sub"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", err
	}
	if claims.Aid != "" {
		return claims.Aid, nil
	}
	if claims.Sub != "" {
		return claims.Sub, nil
	}
	return "", fmt.Errorf("line: JWT has no aid/sub claim")
}

// DecryptSelf decrypts an incoming E2EE Message that was sent to this account by
// this same client (self-chat / own key). meta from/to come from the message;
// keyIds come from the chunks; it uses this client's registered keypair.
func (c *Client) DecryptSelf(m *Message) ([]byte, error) {
	if c.e2eeKeyID == 0 {
		return nil, fmt.Errorf("line: call SetupE2EE first")
	}
	sKey, rKey, err := ChunkKeyIDs(m.Chunks)
	if err != nil {
		return nil, err
	}
	meta := E2EEMeta{
		FromMid:       m.From,
		ToMid:         m.To,
		SenderKeyID:   sKey,
		ReceiverKeyID: rKey,
		Version:       2,
		ContentType:   int32(m.ContentType),
	}
	// self: peer public key is our own registered public key.
	return DecryptE2EEMessage(m.Chunks, c.e2eePriv, c.e2eePub, meta)
}

// readTalkException decodes a TalkException-like struct {1:i32 code, 2:string reason}.
func readTalkException(ctx context.Context, p thrift.TProtocol) (int32, string) {
	var code int32
	var reason string
	if _, err := p.ReadStructBegin(ctx); err != nil {
		return 0, "<unreadable>"
	}
	for {
		_, ft, fid, err := p.ReadFieldBegin(ctx)
		if err != nil || ft == thrift.STOP {
			break
		}
		switch {
		case fid == 1 && ft == thrift.I32:
			code, _ = p.ReadI32(ctx)
		case ft == thrift.STRING && reason == "":
			reason, _ = p.ReadString(ctx)
		default:
			_ = p.Skip(ctx, ft)
		}
		_ = p.ReadFieldEnd(ctx)
	}
	return code, reason
}

// SetE2EEIdentity sets a previously-registered E2EE keypair + keyId on the client
// (so you register once and persist/reuse it instead of rotating keys each run).
func (c *Client) SetE2EEIdentity(priv, pub []byte, keyID int32) {
	c.e2eePriv, c.e2eePub, c.e2eeKeyID = priv, pub, keyID
}

// E2EEIdentity returns the client's current registered keypair + keyId.
func (c *Client) E2EEIdentity() (priv, pub []byte, keyID int32) {
	return c.e2eePriv, c.e2eePub, c.e2eeKeyID
}

// --- M2: resilient receive + auth errors -------------------------------------

// ErrAuth is returned when the server rejects the token (re-auth/refresh needed).
var ErrAuth = errors.New("line: authentication failed (token invalid or expired)")

// ReceiveP4 is the production receiver: it long-polls /P4 (up to a ~70-min hold)
// from startRev, dispatches each op to onOp, advances the revision, and
// reconnects with capped exponential backoff on transport errors. It returns on
// ctx cancellation or an unrecoverable auth error (ErrAuth). Account-safety:
// throwaway accounts only; do not also poll the same account with the real app.
func (c *Client) ReceiveP4(ctx context.Context, startRev int64, onOp func(*Operation)) error {
	rev := startRev
	backoff := time.Second
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		resp, err := c.syncPath(ctx, PathLongPoll, &SyncRequest{LastRevision: rev, Count: 100})
		if err != nil {
			if errors.Is(err, ErrAuth) {
				return err // caller should refresh the token and restart
			}
			// transport hiccup / long-poll cut: back off and retry.
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(backoff):
			}
			if backoff < 30*time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = time.Second // recovered
		if resp.FullSyncResponse != nil {
			rev = resp.FullSyncResponse.Revision
			continue
		}
		if resp.OperationResponse == nil {
			continue // empty hold expired; re-poll
		}
		for _, op := range resp.OperationResponse.Operations {
			onOp(op)
			if op.Revision > rev {
				rev = op.Revision
			}
		}
	}
}

// syncPath runs a sync against an explicit path (/S4 immediate or /P4 long-poll).
func (c *Client) syncPath(ctx context.Context, path string, req *SyncRequest) (*SyncResponse, error) {
	if req.Count == 0 {
		req.Count = 100
	}
	out := &SyncResponse{}
	if err := c.callInto(ctx, path, "sync", &syncArgs{Request: req}, out); err != nil {
		return nil, err
	}
	return out, nil
}

// isAuthReason reports whether a server message indicates an auth failure.
func isAuthReason(s string) bool {
	s = strings.ToLower(s)
	return strings.Contains(s, "authentication failed") || strings.Contains(s, "must refresh") ||
		strings.Contains(s, "invalid token") || strings.Contains(s, "not authorized")
}
