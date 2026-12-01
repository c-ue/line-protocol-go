// live-test — LOCAL ONLY, NOT part of the published repo.
//
// Proves the Go transport stack (headers + Thrift Compact body) against the
// real LINE gateway using a THROWAWAY account's access token (read from env,
// never hardcoded). Read-only: calls getProfile. Operator-gated by design —
// run only against a disposable account you own.
//
//	source ~/line-re/captures/live-tokens.env
//	go run ./cmd/live-test
package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/apache/thrift/lib/go/thrift"
)

const (
	gateway = "https://legy-us.aws.line-apps.com"
	pathS4  = "/S4" // TalkService
	appHdr  = "ANDROID\t26.11.0\tAndroid OS\t15"
)

func main() {
	token := os.Getenv("LINE_AUTH_TOKEN")
	access := os.Getenv("LINE_ACCESS_TOKEN")
	if token == "" && access == "" {
		fmt.Fprintln(os.Stderr, "set LINE_AUTH_TOKEN / LINE_ACCESS_TOKEN (source live-tokens.env)")
		os.Exit(2)
	}
	ctx := context.Background()

	// Build getProfile(syncReason=0) as Thrift Compact.
	buf := thrift.NewTMemoryBuffer()
	p := thrift.NewTCompactProtocolConf(buf, &thrift.TConfiguration{})
	must(p.WriteMessageBegin(ctx, "getProfile", thrift.CALL, 0))
	must(p.WriteStructBegin(ctx, "getProfile_args"))
	must(p.WriteFieldBegin(ctx, "syncReason", thrift.I32, 1))
	must(p.WriteI32(ctx, 0))
	must(p.WriteFieldEnd(ctx))
	must(p.WriteFieldStop(ctx))
	must(p.WriteStructEnd(ctx))
	must(p.WriteMessageEnd(ctx))
	body := buf.Bytes()
	fmt.Printf("[*] getProfile Compact body (%d bytes): %x\n", len(body), body)

	// Try the legacy authToken first, then the TokenV3 access token.
	for _, cand := range []struct{ name, val string }{
		{"authToken", token}, {"accessToken(JWT)", access},
	} {
		if cand.val == "" {
			continue
		}
		fmt.Printf("\n=== POST %s%s  with X-Line-Access = %s ===\n", gateway, pathS4, cand.name)
		status, respBody, err := post(gateway+pathS4, cand.val, body)
		if err != nil {
			fmt.Printf("    transport error: %v\n", err)
			continue
		}
		fmt.Printf("    HTTP %d, %d bytes\n", status, len(respBody))
		if len(respBody) == 0 {
			continue
		}
		fmt.Printf("    resp head hex: %x\n", respBody[:min(48, len(respBody))])
		decodeThrift(ctx, respBody)
	}
}

func post(url, token string, body []byte) (int, []byte, error) {
	req, err := http.NewRequest("POST", url, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("X-Line-Access", token)
	req.Header.Set("X-Line-Application", appHdr)
	req.Header.Set("x-lal", "en_US")
	req.Header.Set("Content-Type", "application/x-thrift")
	req.Header.Set("User-Agent", "Line/26.11.0")
	req.Header.Set("Accept-Encoding", "gzip, deflate")
	cl := &http.Client{Timeout: 20 * time.Second}
	resp, err := cl.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b, nil
}

// decodeThrift tries to read a Compact message header from the reply so we can
// tell a valid Thrift response (success or exception) from an HTML/error body.
func decodeThrift(ctx context.Context, b []byte) {
	rbuf := thrift.NewTMemoryBuffer()
	rbuf.Write(b)
	rp := thrift.NewTCompactProtocolConf(rbuf, &thrift.TConfiguration{})
	name, typ, seq, err := rp.ReadMessageBegin(ctx)
	if err != nil {
		fmt.Printf("    not Thrift Compact at top level: %v\n", err)
		if len(b) > 0 && (b[0] == '<' || b[0] == '{') {
			fmt.Printf("    body looks like text: %s\n", string(b[:min(200, len(b))]))
		}
		return
	}
	kind := map[thrift.TMessageType]string{thrift.REPLY: "REPLY", thrift.EXCEPTION: "EXCEPTION", thrift.CALL: "CALL"}[typ]
	fmt.Printf("    ✓ Thrift reply: method=%q type=%s seq=%d  → transport + auth + Compact WORK\n", name, kind, seq)

	// getProfile_result: field 0 = Profile (success), else an exception struct.
	_, _ = rp.ReadStructBegin(ctx)
	_, ftyp, fid, _ := rp.ReadFieldBegin(ctx)
	if ftyp == thrift.STRUCT && fid == 0 {
		// Profile struct: 1 mid(string), 22 displayName(string) — cb8/g7.java.
		_, _ = rp.ReadStructBegin(ctx)
		for {
			_, pt, pid, e := rp.ReadFieldBegin(ctx)
			if e != nil || pt == thrift.STOP {
				break
			}
			switch pid {
			case 1:
				v, _ := rp.ReadString(ctx)
				fmt.Printf("    Profile.mid         = %s\n", v)
			case 22:
				v, _ := rp.ReadString(ctx)
				fmt.Printf("    Profile.displayName = %q\n", v)
			default:
				_ = rp.Skip(ctx, pt)
			}
			_ = rp.ReadFieldEnd(ctx)
		}
		fmt.Println("    → getProfile SUCCESS: real Profile decoded end-to-end")
	} else if ftyp == thrift.STRUCT {
		// exception: field 1 often a code, field 2 a reason string.
		_, _ = rp.ReadStructBegin(ctx)
		for {
			_, et, eid, e := rp.ReadFieldBegin(ctx)
			if e != nil || et == thrift.STOP {
				break
			}
			if et == thrift.STRING {
				v, _ := rp.ReadString(ctx)
				fmt.Printf("    exception field %d = %q\n", eid, v)
			} else {
				_ = rp.Skip(ctx, et)
			}
			_ = rp.ReadFieldEnd(ctx)
		}
	}
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "encode:", err)
		os.Exit(1)
	}
}
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
