// validate-ext exercises the friend-add + E2EE extensions with zero network.
//
// It proves, all offline:
//  1. Every new Thrift struct round-trips through TCompactProtocol
//     (encode -> decode -> assert equal).
//  2. The `identifier` union encodes exactly one arm (searchId OR ticket) and
//     decodes back to the same arm.
//  3. The E2EE v2 crypto is self-consistent: A encrypts, B decrypts, equal.
//
// Build/run: cd goclient && go build ./... && go run ./cmd/validate-ext
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"os"

	"github.com/apache/thrift/lib/go/thrift"
	"github.com/jesse/lineclient/line"
)

var failed bool

func main() {
	ctx := context.Background()

	// --- A. Friend-add structs --------------------------------------------
	fmt.Println("== Friend-add structs ==")

	// identifier union: searchId arm
	{
		orig := line.SearchIDIdentifier("dummyid01")
		got := &line.ContactIdentifier{}
		roundTrip(ctx, "ContactIdentifier{searchId}", orig, got)
		check("  union kind=searchId", got.Kind() == line.IdentifierSearchID && got.SearchID == "dummyid01" && got.Ticket == "")
	}
	// identifier union: ticket arm
	{
		orig := line.TicketIdentifier("dummyticket")
		got := &line.ContactIdentifier{}
		roundTrip(ctx, "ContactIdentifier{ticket}", orig, got)
		check("  union kind=ticket", got.Kind() == line.IdentifierTicket && got.Ticket == "dummyticket" && got.SearchID == "")
	}

	// FindContactBySearchIdOrTicketV3Request (wraps the union)
	{
		orig := &line.FindContactBySearchIdOrTicketV3Request{Identifier: line.TicketIdentifier("dummyticket")}
		got := &line.FindContactBySearchIdOrTicketV3Request{}
		roundTrip(ctx, "FindContactBySearchIdOrTicketV3Request", orig, got)
		check("  request.identifier.ticket preserved",
			got.Identifier != nil && got.Identifier.Kind() == line.IdentifierTicket && got.Identifier.Ticket == "dummyticket")
	}

	// GetContactV3Response with nested TargetProfileDetail
	{
		orig := &line.GetContactV3Response{
			TargetUserMid: "u00000000000000000000000000000001",
			UserType:      line.UserTypeUser,
			TargetProfileDetail: &line.TargetProfileDetail{
				SnapshotTimeMillis: 1796148094658,
				ProfileName:        "Dummy Name",
				PicturePath:        "/0hO92QIPYUEBYPKA6SMtVvQX",
				MusicProfile:       `{"id":"abc","name":"song"}`,
			},
		}
		got := &line.GetContactV3Response{}
		roundTrip(ctx, "GetContactV3Response", orig, got)
		ok := got.TargetUserMid == orig.TargetUserMid &&
			got.UserType == orig.UserType &&
			got.TargetProfileDetail != nil &&
			got.TargetProfileDetail.ProfileName == "Dummy Name" &&
			got.TargetProfileDetail.PicturePath == orig.TargetProfileDetail.PicturePath &&
			got.TargetProfileDetail.MusicProfile == orig.TargetProfileDetail.MusicProfile &&
			got.TargetProfileDetail.SnapshotTimeMillis == 1796148094658
		check("  response + nested TargetProfileDetail preserved", ok)
	}

	// AddFriendByMidRequest with AddFriendTracking
	{
		orig := &line.AddFriendByMidRequest{
			ReqSeq:  1005,
			UserMid: "u00000000000000000000000000000001",
			Tracking: &line.AddFriendTracking{
				Reference: `{"screen":"friendAdd:idSearch","spec":"native"}`,
			},
		}
		got := &line.AddFriendByMidRequest{}
		roundTrip(ctx, "AddFriendByMidRequest", orig, got)
		ok := got.ReqSeq == 1005 && got.UserMid == orig.UserMid &&
			got.Tracking != nil && got.Tracking.Reference == orig.Tracking.Reference
		check("  reqSeq/userMid/tracking.reference preserved", ok)
	}

	// AddFriendByMidResponse (empty struct)
	{
		orig := &line.AddFriendByMidResponse{}
		got := &line.AddFriendByMidResponse{}
		roundTrip(ctx, "AddFriendByMidResponse (empty)", orig, got)
	}

	// FindContactByPhoneV3Request
	{
		orig := &line.FindContactByPhoneV3Request{Phone: "+886912345678"}
		got := &line.FindContactByPhoneV3Request{}
		roundTrip(ctx, "FindContactByPhoneV3Request", orig, got)
		check("  phone preserved", got.Phone == "+886912345678")
	}

	// UserTicket (non-contiguous field ids 1,10,21)
	{
		orig := &line.UserTicket{ID: "dummyticket123", ExpirationTime: 1796148452406, MaxUseCount: 1}
		got := &line.UserTicket{}
		roundTrip(ctx, "UserTicket", orig, got)
		check("  id/expirationTime/maxUseCount preserved",
			got.ID == "dummyticket123" && got.ExpirationTime == 1796148452406 && got.MaxUseCount == 1)
	}

	// --- B. E2EE Thrift structs -------------------------------------------
	fmt.Println("\n== E2EE structs ==")
	{
		orig := &line.E2EEPublicKey{
			Version:     1,
			KeyID:       5809058,
			KeyData:     bytes.Repeat([]byte{0xAB}, 32),
			CreatedTime: 0,
		}
		got := &line.E2EEPublicKey{}
		roundTrip(ctx, "E2EEPublicKey", orig, got)
		check("  version/keyId/keyData(32B) preserved",
			got.Version == 1 && got.KeyID == 5809058 && bytes.Equal(got.KeyData, orig.KeyData))
	}
	{
		orig := &line.E2EENegotiationResult{
			AllowedTypes: []int32{1, 3, 14, 0, 2}, // IMAGE,AUDIO,FILE,NONE,VIDEO (ids illustrative)
			PublicKey:    &line.E2EEPublicKey{Version: 1, KeyID: 5809058, KeyData: bytes.Repeat([]byte{0x01}, 32)},
			SpecVersion:  2,
		}
		got := &line.E2EENegotiationResult{}
		roundTrip(ctx, "E2EENegotiationResult", orig, got)
		ok := len(got.AllowedTypes) == 5 && got.SpecVersion == 2 &&
			got.PublicKey != nil && got.PublicKey.KeyID == 5809058 &&
			bytes.Equal(got.PublicKey.KeyData, orig.PublicKey.KeyData)
		check("  allowedTypes(set)/publicKey/specVersion preserved", ok)
	}

	// --- C. E2EE crypto round-trip (A -> B) -------------------------------
	fmt.Println("\n== E2EE v2 crypto round-trip ==")
	{
		aPriv, aPub, err := line.GenerateE2EEKeyPair()
		if err != nil {
			die("gen A keypair: %v", err)
		}
		bPriv, bPub, err := line.GenerateE2EEKeyPair()
		if err != nil {
			die("gen B keypair: %v", err)
		}
		const aKeyID, bKeyID = int32(5809058), int32(777001)
		// Real E2EE plaintext is a JSON object {"text":...} (h68/m.java).
		plaintext := []byte(`{"text":"hello from go 🐧 — E2EE v2 round trip"}`)
		meta := line.E2EEMeta{
			FromMid:       "u00000000000000000000000000000001",
			ToMid:         "u00000000000000000000000000000002",
			SenderKeyID:   aKeyID,
			ReceiverKeyID: bKeyID,
			Version:       2,
			ContentType:   0,
		}

		// A encrypts for B (AAD binds from/to/keyIds/version/contentType).
		chunks, err := line.EncryptE2EEMessage(plaintext, aPriv, bPub, meta)
		if err != nil {
			die("encrypt: %v", err)
		}
		lens := make([]int, len(chunks))
		for i, c := range chunks {
			lens[i] = len(c)
		}
		fmt.Printf("  chunk byte lengths: %v  (captures show [16, N, 12, 4, 4])\n", lens)
		check("  5 chunks", len(chunks) == 5)
		check("  chunk[0] salt = 16 bytes", len(chunks[0]) == 16)
		check("  chunk[1] ciphertext = len(plaintext)+16 (GCM tag)", len(chunks[1]) == len(plaintext)+16)
		check("  chunk[2] nonce = 12 bytes", len(chunks[2]) == 12)
		check("  chunk[3] senderKeyId = 4 bytes", len(chunks[3]) == 4)
		check("  chunk[4] receiverKeyId = 4 bytes", len(chunks[4]) == 4)

		sKey, rKey, err := line.ChunkKeyIDs(chunks)
		if err != nil {
			die("chunk keyids: %v", err)
		}
		check("  keyIds decode big-endian (sender,receiver)", sKey == aKeyID && rKey == bKeyID)

		// B decrypts with its private key + A's public key.
		got, err := line.DecryptE2EEMessage(chunks, bPriv, aPub, meta)
		if err != nil {
			die("decrypt: %v", err)
		}
		check("  B decrypts A's message to original plaintext", bytes.Equal(got, plaintext))

		// Wrong key must fail (sanity that it is really authenticated).
		wrongPriv, _, _ := line.GenerateE2EEKeyPair()
		if _, err := line.DecryptE2EEMessage(chunks, wrongPriv, aPub, meta); err == nil {
			check("  wrong private key fails to decrypt", false)
		} else {
			check("  wrong private key fails to decrypt", true)
		}

		// Tampered AAD (rewrite sender mid) must fail GCM auth.
		badMeta := meta
		badMeta.FromMid = "u0000000000000000000000000000dead"
		if _, err := line.DecryptE2EEMessage(chunks, bPriv, aPub, badMeta); err == nil {
			check("  mismatched AAD (from mid) fails to decrypt", false)
		} else {
			check("  mismatched AAD (from mid) fails to decrypt", true)
		}

		// Show a sample encrypted chunk set as hex (dummy keys, safe to print).
		fmt.Printf("  sample chunk[0] salt: %s\n", hex.EncodeToString(chunks[0]))
	}

	if failed {
		fmt.Println("\nRESULT: FAIL")
		os.Exit(1)
	}
	fmt.Println("\nRESULT: all offline extension checks passed")
}

// roundTrip encodes orig via Compact, prints the wire bytes, then decodes into
// got, failing the run on any codec error.
func roundTrip(ctx context.Context, name string, orig, got thriftRW) {
	buf, p := line.NewCompactBuffer()
	if err := orig.Write(ctx, p); err != nil {
		die("encode %s: %v", name, err)
	}
	wire := buf.Bytes()
	fmt.Printf("%s wire (%d bytes): %s\n", name, len(wire), hex.EncodeToString(wire))
	_, rp := readerFrom(wire)
	if err := got.Read(ctx, rp); err != nil {
		die("decode %s: %v", name, err)
	}
}

type thriftRW interface {
	Write(ctx context.Context, p thrift.TProtocol) error
	Read(ctx context.Context, p thrift.TProtocol) error
}

func check(label string, ok bool) {
	if ok {
		fmt.Printf("  OK:%s\n", label)
		return
	}
	fmt.Printf("  FAIL:%s\n", label)
	failed = true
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
