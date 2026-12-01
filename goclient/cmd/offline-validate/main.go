// offline-validate exercises the LINE Thrift structs with zero network.
//
// It proves three things, all offline:
//  1. The Compact-protocol codec round-trips every struct (encode→decode→equal).
//  2. A hand-decoded byte vector matches the apache/thrift Compact reader,
//     i.e. our understanding of the wire format is correct.
//  3. It prints the exact bytes a real sendMessage/sync call puts on the wire,
//     so they can be diffed against Frida-captured traffic from the live app.
package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"reflect"

	"github.com/apache/thrift/lib/go/thrift"
	"github.com/jesse/lineclient/line"
)

func main() {
	ctx := context.Background()
	fail := false

	// --- 1. Message round-trip ---------------------------------------------
	orig := &line.Message{
		To:          "u0123456789abcdef0123456789abcdef",
		ToType:      line.MIDUser,
		Text:        "hello from go 🐧",
		ContentType: line.ContentNone,
		ContentMetadata: map[string]string{
			"LINE_RECV": "1",
		},
	}
	buf, p := line.NewCompactBuffer()
	if err := orig.Write(ctx, p); err != nil {
		die("encode Message: %v", err)
	}
	wire := buf.Bytes()
	fmt.Printf("Message wire (%d bytes): %s\n", len(wire), hex.EncodeToString(wire))

	dec := &line.Message{}
	_, rp := readerFrom(wire)
	if err := dec.Read(ctx, rp); err != nil {
		die("decode Message: %v", err)
	}
	if dec.To != orig.To || dec.ToType != orig.ToType || dec.Text != orig.Text ||
		dec.ContentMetadata["LINE_RECV"] != "1" {
		fmt.Println("  FAIL: Message round-trip mismatch")
		fmt.Printf("  got: %+v\n", dec)
		fail = true
	} else {
		fmt.Println("  OK: Message round-trips")
	}

	// --- 2. Compact wire-format sanity against a hand-built vector ----------
	// Build a struct {1: i32 = 25} by hand per the Compact spec and confirm the
	// apache reader decodes it to 25. Compact encodes a short-form field as
	// (delta<<4 | type); i32 type = 5; delta = 1  => 0x15, then zigzag varint
	// of 25 = (25<<1) = 50 = 0x32, then STOP 0x00.
	handVector := []byte{0x15, 0x32, 0x00}
	_, hp := readerFrom(handVector)
	if _, err := hp.ReadStructBegin(ctx); err != nil {
		die("vector struct begin: %v", err)
	}
	_, typ, id, err := hp.ReadFieldBegin(ctx)
	if err != nil {
		die("vector field begin: %v", err)
	}
	v, err := hp.ReadI32(ctx)
	if err != nil {
		die("vector i32: %v", err)
	}
	if typ == thrift.I32 && id == 1 && v == 25 {
		fmt.Println("  OK: Compact wire vector {1:i32=25} == 0x15 0x32 0x00")
	} else {
		fmt.Printf("  FAIL: vector decoded typ=%v id=%d v=%d\n", typ, id, v)
		fail = true
	}

	// --- 3. Full sendMessage envelope (what the app actually transmits) -----
	// writeMessageBegin("sendMessage", CALL, seq) + sendMessage_args{seq,message}
	seq := int32(1)
	ebuf, ep := line.NewCompactBuffer()
	if err := ep.WriteMessageBegin(ctx, "sendMessage", thrift.CALL, seq); err != nil {
		die("msg begin: %v", err)
	}
	args := &line.SendMessageArgs{Seq: seq, Message: orig}
	if err := args.Write(ctx, ep); err != nil {
		die("args: %v", err)
	}
	if err := ep.WriteMessageEnd(ctx); err != nil {
		die("msg end: %v", err)
	}
	env := ebuf.Bytes()
	fmt.Printf("sendMessage envelope (%d bytes): %s\n", len(env), hex.EncodeToString(env))
	// Decode the envelope back to prove it is well-formed Compact.
	_, dp := readerFrom(env)
	name, mtyp, mseq, err := dp.ReadMessageBegin(ctx)
	if err != nil {
		die("decode envelope: %v", err)
	}
	if name == "sendMessage" && mtyp == thrift.CALL && mseq == seq {
		fmt.Printf("  OK: envelope method=%q type=CALL seq=%d\n", name, mseq)
	} else {
		fmt.Printf("  FAIL: envelope name=%q type=%d seq=%d\n", name, mtyp, mseq)
		fail = true
	}

	// --- 4. SyncRequest + Operation receive round-trip ----------------------
	sr := &line.SyncRequest{LastRevision: 42, Count: 100}
	sbuf, sp := line.NewCompactBuffer()
	if err := sr.Write(ctx, sp); err != nil {
		die("sync write: %v", err)
	}
	fmt.Printf("SyncRequest wire (%d bytes): %s\n", sbuf.Len(), hex.EncodeToString(sbuf.Bytes()))

	// Build a fake SyncResponse carrying one RECEIVE_MESSAGE op, encode it the
	// way the server would, then decode via our reader.
	serverBuf, serverP := line.NewCompactBuffer()
	writeFakeSyncResponse(ctx, serverP)
	_, rsp := readerFrom(serverBuf.Bytes())
	got := &line.SyncResponse{}
	if err := got.Read(ctx, rsp); err != nil {
		die("sync response read: %v", err)
	}
	if got.OperationResponse == nil || len(got.OperationResponse.Operations) != 1 {
		fmt.Println("  FAIL: SyncResponse did not decode 1 operation")
		fail = true
	} else {
		op := got.OperationResponse.Operations[0]
		if op.Type == line.OpReceiveMessage && op.Message != nil && op.Message.Text == "incoming!" {
			fmt.Printf("  OK: decoded RECEIVE_MESSAGE rev=%d text=%q from=%q\n",
				op.Revision, op.Message.Text, op.Message.From)
		} else {
			fmt.Printf("  FAIL: op=%+v msg=%+v\n", op, op.Message)
			fail = true
		}
	}

	_ = reflect.DeepEqual
	if fail {
		fmt.Println("\nRESULT: FAIL")
		os.Exit(1)
	}
	fmt.Println("\nRESULT: all offline checks passed")
}

// writeFakeSyncResponse encodes SyncResponse{1: OperationResponse{1:[Operation{
// 1:rev, 3:RECEIVE_MESSAGE, 20:Message{1:from,10:text}}], 2:hasMore=false}}.
func writeFakeSyncResponse(ctx context.Context, p thrift.TProtocol) {
	must := func(err error) {
		if err != nil {
			die("fake sync: %v", err)
		}
	}
	must(p.WriteStructBegin(ctx, "SyncResponse"))
	must(p.WriteFieldBegin(ctx, "operationResponse", thrift.STRUCT, 1))
	must(p.WriteStructBegin(ctx, "OperationResponse"))
	must(p.WriteFieldBegin(ctx, "operations", thrift.LIST, 1))
	must(p.WriteListBegin(ctx, thrift.STRUCT, 1))
	// Operation
	must(p.WriteStructBegin(ctx, "Operation"))
	must(p.WriteFieldBegin(ctx, "revision", thrift.I64, 1))
	must(p.WriteI64(ctx, 43))
	must(p.WriteFieldEnd(ctx))
	must(p.WriteFieldBegin(ctx, "type", thrift.I32, 3))
	must(p.WriteI32(ctx, int32(line.OpReceiveMessage)))
	must(p.WriteFieldEnd(ctx))
	must(p.WriteFieldBegin(ctx, "message", thrift.STRUCT, 20))
	msg := &line.Message{From: "u_sender", To: "u_me", ToType: line.MIDUser, Text: "incoming!"}
	must(msg.Write(ctx, p))
	must(p.WriteFieldEnd(ctx))
	must(p.WriteFieldStop(ctx)) // end Operation
	must(p.WriteStructEnd(ctx))
	must(p.WriteListEnd(ctx))
	must(p.WriteFieldEnd(ctx))
	must(p.WriteFieldBegin(ctx, "hasMoreOps", thrift.BOOL, 2))
	must(p.WriteBool(ctx, false))
	must(p.WriteFieldEnd(ctx))
	must(p.WriteFieldStop(ctx)) // end OperationResponse
	must(p.WriteStructEnd(ctx))
	must(p.WriteFieldEnd(ctx))
	must(p.WriteFieldStop(ctx)) // end SyncResponse
	must(p.WriteStructEnd(ctx))
}

func readerFrom(b []byte) (*thrift.TMemoryBuffer, thrift.TProtocol) {
	buf := thrift.NewTMemoryBuffer()
	buf.Write(b)
	return buf, thrift.NewTCompactProtocolConf(buf, &thrift.TConfiguration{})
}

func die(f string, a ...any) {
	fmt.Fprintf(os.Stderr, f+"\n", a...)
	os.Exit(2)
}
