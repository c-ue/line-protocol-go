package line

// transport.go documents the real-server HTTP transport for the LINE Thrift
// endpoints. It is a SCAFFOLD ONLY.
//
// !!! NOT WIRED !!!
// Real-server calls are gated by the operator and are a separate future step.
// Nothing here opens a socket: Do() deliberately refuses to send. Do not add a
// live http.Post without the operator's explicit go-ahead — the whole analysis
// so far is OFFLINE (static + captured traffic), by design.
//
// Transport facts (from analysis/LINE-protocol.md):
//   - Body: Apache Thrift Compact Protocol (protocol id 0x82) — exactly what
//     NewCompactBuffer() + the Write methods in this package produce.
//   - Host: the LEGY gateway (resolved dynamically by the app). Left as a
//     placeholder; this code never dials it.
//   - Endpoint paths (o40/a.java): /S4 normal TalkService, /C5 compact
//     sendMessage, /ECA5 E2EE message, /P4 long-poll receive, /api/v4p/rs auth.

import (
	"context"
	"errors"

	"github.com/apache/thrift/lib/go/thrift"
)

// Endpoint paths on the LEGY gateway.
const (
	PathNormal      = "/S4"          // TalkService sync calls (sendMessage, sync)
	PathCompactMsg  = "/C5"          // sendMessage, LINE compact framing
	PathE2EEMessage = "/ECA5"        // E2EE encrypted message
	PathLongPoll    = "/P4"          // receive long-poll (~70 min hold)
	PathAuth        = "/api/v4p/rs"  // AuthService login/session
)

// HTTP header names LINE attaches to transport requests.
const (
	HeaderAccess      = "X-Line-Access"      // authToken after login
	HeaderApplication = "X-Line-Application" // e.g. "ANDROID\t26.11.0\tAndroid OS\t15"
	HeaderAcceptLang  = "x-lal"              // e.g. "zh-Hant_TW"
	HeaderMID         = "X-Line-Mid"         // user mid
)

// Transport holds the config a real client would need. Placeholders only.
type Transport struct {
	Host        string            // LEGY gateway host — placeholder, never dialed here
	Path        string            // one of the Path* constants
	AccessToken string            // X-Line-Access
	Application string            // X-Line-Application
	AcceptLang  string            // x-lal
	ExtraHeader map[string]string // any additional headers
}

// ErrTransportNotWired is returned by Do until the operator wires a real client.
var ErrTransportNotWired = errors.New("line: real-server transport is gated by the operator and not wired (offline build)")

// Encode serializes a request struct to Compact-protocol bytes — the exact body
// that would be POSTed. This is pure/offline and safe to call.
func (t *Transport) Encode(ctx context.Context, method string, seq int32, args thriftStruct) ([]byte, error) {
	buf, p := NewCompactBuffer()
	if err := p.WriteMessageBegin(ctx, method, thrift.CALL, seq); err != nil {
		return nil, err
	}
	if err := args.Write(ctx, p); err != nil {
		return nil, err
	}
	if err := p.WriteMessageEnd(ctx); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Do is where a real round-trip would live. It is intentionally inert.
func (t *Transport) Do(ctx context.Context, body []byte) ([]byte, error) {
	// NOT WIRED: real-server calls are gated by the operator.
	//
	// A future, operator-approved implementation would do roughly:
	//   req, _ := http.NewRequestWithContext(ctx, "POST", "https://"+t.Host+t.Path, bytes.NewReader(body))
	//   req.Header.Set(HeaderApplication, t.Application)
	//   req.Header.Set(HeaderAcceptLang, t.AcceptLang)
	//   if t.AccessToken != "" { req.Header.Set(HeaderAccess, t.AccessToken) }
	//   resp, err := http.DefaultClient.Do(req)   // <-- deliberately absent
	//   ...read resp.Body, return bytes...
	return nil, ErrTransportNotWired
}
