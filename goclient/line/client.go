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
	"fmt"
	"io"
	"net/http"
	"time"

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
