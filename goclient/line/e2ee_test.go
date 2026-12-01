package line

import (
	"bytes"
	"context"
	"testing"

	"github.com/apache/thrift/lib/go/thrift"
)

// thriftRW is satisfied by every struct in this package (Write + Read).
type thriftRW interface {
	Write(ctx context.Context, p thrift.TProtocol) error
	Read(ctx context.Context, p thrift.TProtocol) error
}

// mustRoundTrip encodes orig with the production Compact codec and decodes into got.
func mustRoundTrip(t *testing.T, ctx context.Context, orig, got thriftRW) {
	t.Helper()
	buf, p := NewCompactBuffer()
	if err := orig.Write(ctx, p); err != nil {
		t.Fatalf("encode: %v", err)
	}
	rbuf := thrift.NewTMemoryBuffer()
	rbuf.Write(buf.Bytes())
	rp := thrift.NewTCompactProtocolConf(rbuf, &thrift.TConfiguration{})
	if err := got.Read(ctx, rp); err != nil {
		t.Fatalf("decode: %v", err)
	}
}

// TestE2EERoundTrip generates two X25519 keypairs, encrypts A->B, decrypts with
// B, and asserts the plaintext survives. It also checks the captured chunk
// shape [16, N, 12, 4, 4] and that a wrong key fails to decrypt.
func TestE2EERoundTrip(t *testing.T) {
	aPriv, aPub, err := GenerateE2EEKeyPair()
	if err != nil {
		t.Fatalf("gen A: %v", err)
	}
	bPriv, bPub, err := GenerateE2EEKeyPair()
	if err != nil {
		t.Fatalf("gen B: %v", err)
	}
	const aKeyID, bKeyID = int32(5809058), int32(777001)
	// Real E2EE plaintext is a JSON object {"text":...}; crypto treats it as bytes.
	plaintext := []byte(`{"text":"secret 1-on-1 message 🐧"}`)
	meta := E2EEMeta{
		FromMid:       "u00000000000000000000000000000001",
		ToMid:         "u00000000000000000000000000000002",
		SenderKeyID:   aKeyID,
		ReceiverKeyID: bKeyID,
		Version:       2,
		ContentType:   0,
	}

	chunks, err := EncryptE2EEMessage(plaintext, aPriv, bPub, meta)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if len(chunks) != 5 {
		t.Fatalf("want 5 chunks, got %d", len(chunks))
	}
	if len(chunks[0]) != 16 || len(chunks[2]) != 12 || len(chunks[3]) != 4 || len(chunks[4]) != 4 {
		t.Fatalf("chunk shape = [%d %d %d %d %d], want [16 N 12 4 4]",
			len(chunks[0]), len(chunks[1]), len(chunks[2]), len(chunks[3]), len(chunks[4]))
	}
	if len(chunks[1]) != len(plaintext)+16 {
		t.Fatalf("ciphertext len %d, want plaintext+16=%d", len(chunks[1]), len(plaintext)+16)
	}

	sKey, rKey, err := ChunkKeyIDs(chunks)
	if err != nil {
		t.Fatalf("keyids: %v", err)
	}
	if sKey != aKeyID || rKey != bKeyID {
		t.Fatalf("keyids = (%d,%d), want (%d,%d)", sKey, rKey, aKeyID, bKeyID)
	}

	got, err := DecryptE2EEMessage(chunks, bPriv, aPub, meta)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("decrypted %q, want %q", got, plaintext)
	}

	wrongPriv, _, _ := GenerateE2EEKeyPair()
	if _, err := DecryptE2EEMessage(chunks, wrongPriv, aPub, meta); err == nil {
		t.Fatal("decrypt with wrong key should fail")
	}

	// Tampered AAD (e.g. attacker rewrites the sender mid) must fail the GCM
	// authentication — this is the whole point of binding from/to/keyIds.
	badMeta := meta
	badMeta.FromMid = "u0000000000000000000000000000dead"
	if _, err := DecryptE2EEMessage(chunks, bPriv, aPub, badMeta); err == nil {
		t.Fatal("decrypt with mismatched AAD (from mid) should fail")
	}
}

// TestFriendStructRoundTrips encodes/decodes each new struct via Compact.
func TestFriendStructRoundTrips(t *testing.T) {
	ctx := context.Background()

	t.Run("union searchId", func(t *testing.T) {
		got := &ContactIdentifier{}
		mustRoundTrip(t, ctx, SearchIDIdentifier("dummyid01"), got)
		if got.Kind() != IdentifierSearchID || got.SearchID != "dummyid01" || got.Ticket != "" {
			t.Fatalf("bad union: %+v", got)
		}
	})
	t.Run("union ticket", func(t *testing.T) {
		got := &ContactIdentifier{}
		mustRoundTrip(t, ctx, TicketIdentifier("dummyticket"), got)
		if got.Kind() != IdentifierTicket || got.Ticket != "dummyticket" || got.SearchID != "" {
			t.Fatalf("bad union: %+v", got)
		}
	})
	t.Run("GetContactV3Response", func(t *testing.T) {
		orig := &GetContactV3Response{
			TargetUserMid:       "udummy",
			UserType:            UserTypeUser,
			TargetProfileDetail: &TargetProfileDetail{SnapshotTimeMillis: 1, ProfileName: "N", PicturePath: "/p", MusicProfile: "{}"},
		}
		got := &GetContactV3Response{}
		mustRoundTrip(t, ctx, orig, got)
		if got.TargetProfileDetail == nil || got.TargetProfileDetail.ProfileName != "N" {
			t.Fatalf("bad profile: %+v", got)
		}
	})
	t.Run("AddFriendByMidRequest", func(t *testing.T) {
		orig := &AddFriendByMidRequest{ReqSeq: 1005, UserMid: "udummy", Tracking: &AddFriendTracking{Reference: `{"spec":"native"}`}}
		got := &AddFriendByMidRequest{}
		mustRoundTrip(t, ctx, orig, got)
		if got.ReqSeq != 1005 || got.Tracking == nil || got.Tracking.Reference != orig.Tracking.Reference {
			t.Fatalf("bad request: %+v", got)
		}
	})
	t.Run("UserTicket", func(t *testing.T) {
		orig := &UserTicket{ID: "tk", ExpirationTime: 99, MaxUseCount: 1}
		got := &UserTicket{}
		mustRoundTrip(t, ctx, orig, got)
		if got.ID != "tk" || got.ExpirationTime != 99 || got.MaxUseCount != 1 {
			t.Fatalf("bad ticket: %+v", got)
		}
	})
	t.Run("E2EENegotiationResult", func(t *testing.T) {
		orig := &E2EENegotiationResult{
			AllowedTypes: []int32{1, 3, 0},
			PublicKey:    &E2EEPublicKey{Version: 1, KeyID: 42, KeyData: bytes.Repeat([]byte{7}, 32)},
			SpecVersion:  2,
		}
		got := &E2EENegotiationResult{}
		mustRoundTrip(t, ctx, orig, got)
		if len(got.AllowedTypes) != 3 || got.PublicKey == nil || got.PublicKey.KeyID != 42 || got.SpecVersion != 2 {
			t.Fatalf("bad negotiation: %+v", got)
		}
	})
}
