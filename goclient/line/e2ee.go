// LINE E2EE v2 — Thrift structs + message crypto.
//
// 1-on-1 chats are end-to-end encrypted by default (group chats and Keep Memo
// are not). The plaintext never rides in Message.text; it is encrypted into
// Message.chunks (list<binary>, field 20) with Message.text empty,
// hasText:false, contentMetadata{"e2eeVersion":"2"} and a byte sessionId.
//
// Thrift source classes (new hh8.c("name",(byte)type,id)):
//
//	E2EEPublicKey          cb8/i9.java
//	E2EENegotiationResult  cb8/h9.java
//	negotiateE2EEPublicKey_args  cb8/im.java  (field 2: string mid)
//
// Captured negotiateE2EEPublicKey reply (captures/interactive-capture.log):
//
//	E2EENegotiationResult(allowedTypes:[IMAGE,AUDIO,FILE,LOCATION,NONE,VIDEO],
//	  publicKey:E2EEPublicKey(version:1, keyId:5809058,
//	  keyData:D7 6C 17 2A ... 32 bytes ..., createdTime:0), specVersion:2)
package line

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"github.com/apache/thrift/lib/go/thrift"
)

// ---------------------------------------------------------------------------
// E2EEPublicKey (cb8/i9.java)
//
//	struct E2EEPublicKey {
//	  1: i32    version
//	  2: i32    keyId
//	  4: binary keyData      // 32-byte Curve25519 public key
//	  5: i64    createdTime
//	}
// ---------------------------------------------------------------------------

type E2EEPublicKey struct {
	Version     int32  // 1  i32
	KeyID       int32  // 2  i32
	KeyData     []byte // 4  binary (32-byte Curve25519)
	CreatedTime int64  // 5  i64
}

func (k *E2EEPublicKey) Write(ctx context.Context, p thrift.TProtocol) error {
	if err := p.WriteStructBegin(ctx, "E2EEPublicKey"); err != nil {
		return err
	}
	w := fieldWriter{ctx: ctx, p: p}
	w.i32(1, k.Version)
	w.i32(2, k.KeyID)
	if k.KeyData != nil {
		w.bin(4, k.KeyData)
	}
	if k.CreatedTime != 0 {
		w.i64(5, k.CreatedTime)
	}
	if w.err != nil {
		return w.err
	}
	if err := p.WriteFieldStop(ctx); err != nil {
		return err
	}
	return p.WriteStructEnd(ctx)
}

func (k *E2EEPublicKey) Read(ctx context.Context, p thrift.TProtocol) error {
	return readStruct(ctx, p, func(id int16, typ thrift.TType) (bool, error) {
		var err error
		switch id {
		case 1:
			k.Version, err = p.ReadI32(ctx)
		case 2:
			k.KeyID, err = p.ReadI32(ctx)
		case 4:
			k.KeyData, err = p.ReadBinary(ctx)
		case 5:
			k.CreatedTime, err = p.ReadI64(ctx)
		default:
			return false, nil
		}
		return true, err
	})
}

// ---------------------------------------------------------------------------
// E2EENegotiationResult (cb8/h9.java)
//
//	struct E2EENegotiationResult {
//	  1: set<i32>      allowedTypes   // NOTE: SET (type 14), not list
//	  2: E2EEPublicKey publicKey
//	  3: i32           specVersion
//	}
//
// The task brief called allowedTypes a list<i32>; the decompiled class and the
// capture show it is a set<i32> (field type byte 14, backed by a HashSet).
// Compact encodes SET and LIST identically, so the wire bytes are the same.
// ---------------------------------------------------------------------------

type E2EENegotiationResult struct {
	AllowedTypes []int32        // 1  set<i32>
	PublicKey    *E2EEPublicKey // 2  struct
	SpecVersion  int32          // 3  i32
}

func (r *E2EENegotiationResult) Write(ctx context.Context, p thrift.TProtocol) error {
	if err := p.WriteStructBegin(ctx, "E2EENegotiationResult"); err != nil {
		return err
	}
	w := fieldWriter{ctx: ctx, p: p}
	if r.AllowedTypes != nil {
		if err := w.setI32(1, r.AllowedTypes); err != nil {
			return err
		}
	}
	if r.PublicKey != nil {
		w.structField(2, r.PublicKey)
	}
	if r.SpecVersion != 0 {
		w.i32(3, r.SpecVersion)
	}
	if w.err != nil {
		return w.err
	}
	if err := p.WriteFieldStop(ctx); err != nil {
		return err
	}
	return p.WriteStructEnd(ctx)
}

func (r *E2EENegotiationResult) Read(ctx context.Context, p thrift.TProtocol) error {
	return readStruct(ctx, p, func(id int16, typ thrift.TType) (bool, error) {
		var err error
		switch id {
		case 1:
			r.AllowedTypes, err = readSetI32(ctx, p)
		case 2:
			r.PublicKey = &E2EEPublicKey{}
			err = r.PublicKey.Read(ctx, p)
		case 3:
			r.SpecVersion, err = p.ReadI32(ctx)
		default:
			return false, nil
		}
		return true, err
	})
}

// ---------------------------------------------------------------------------
// E2EE v2 message crypto
// ---------------------------------------------------------------------------
//
// Chunk layout (Message.chunks, list<binary> field 20). Reconstructed from the
// LINE RE community scheme (CHRLINE encryptE2EEMessageV2) and the chunk-length
// signature in the captures — every captured 1-on-1 message had chunk byte
// lengths [16, N, 12, 4, 4]:
//
//	chunk[0] = salt            (16 random bytes)
//	chunk[1] = ciphertext||tag (AES-256-GCM output: len = len(plaintext)+16)
//	chunk[2] = nonce           (12 random bytes — the AES-GCM nonce/IV)
//	chunk[3] = senderKeyId     (int32, big-endian, 4 bytes)
//	chunk[4] = receiverKeyId   (int32, big-endian, 4 bytes)
//
// Key schedule:
//
//	shared = X25519(myPriv, peerPub)                  // 32-byte ECDH secret
//	gcmKey = SHA256(shared || salt || "Key")          // 32-byte AES-256 key
//	ciphertext = AES-256-GCM.Seal(gcmKey, nonce, plaintext, AAD)
//
// VERIFIED against the app's own decrypt routine h68/m.java (V2 branch) +
// key-schedule h68/d.java:
//   - cipher   = "AES/GCM/NoPadding", 128-bit tag, IV = chunk[2] (transmitted)
//   - gcmKey   = SHA-256(shared || salt || "Key")          (d.f, salt = chunk[0])
//   - AAD      = buildE2EEAAD(...) — NON-EMPTY (h68/m.java `b()`), see below
//   - plaintext is a JSON object, e.g. {"text":"..."} (h68/m.java line ~133
//     does new JSONObject(plaintext).optString("text")), NOT raw text.
//
// The AAD (from h68/m.java `b(from,to,contentType,senderKeyId,receiverKeyId,version)`)
// is an 82-byte buffer:
//   to_mid(33) || from_mid(33) || senderKeyId(i32 BE) || receiverKeyId(i32 BE)
//     || version(i32 BE = 2) || contentType(i32 BE)
// Using an empty AAD (as an earlier draft did) round-trips with itself but is
// rejected by, and cannot decrypt, real LINE traffic. This is now correct.
const (
	e2eeSaltLen  = 16
	e2eeNonceLen = 12 // AES-GCM IV (chunk[2]); GCMParameterSpec(128, iv)
	e2eeAADLen   = 82 // to(33)+from(33)+4*i32
)

// E2EEMeta carries the Message fields that LINE binds into the GCM AAD, so the
// ciphertext is authenticated against who/what it claims to be.
type E2EEMeta struct {
	FromMid       string // Message.from_  (sender mid, 33 bytes)
	ToMid         string // Message.to     (receiver mid, 33 bytes)
	SenderKeyID   int32  // our E2EE key id   -> chunk[3]
	ReceiverKeyID int32  // peer E2EE key id  -> chunk[4]
	Version       int32  // e2eeVersion (2)
	ContentType   int32  // Message.contentType (0 = text/NONE)
}

// buildE2EEAAD reproduces h68/m.java `b(...)` exactly.
func buildE2EEAAD(m E2EEMeta) []byte {
	buf := make([]byte, 0, e2eeAADLen)
	buf = append(buf, []byte(m.ToMid)...)
	buf = append(buf, []byte(m.FromMid)...)
	buf = append(buf, i32be(m.SenderKeyID)...)
	buf = append(buf, i32be(m.ReceiverKeyID)...)
	buf = append(buf, i32be(m.Version)...)
	buf = append(buf, i32be(m.ContentType)...)
	return buf
}

// x25519Shared computes the raw X25519 ECDH shared secret. myPriv and peerPub
// are 32-byte X25519 scalars/points. Uses the stdlib crypto/ecdh (RFC 7748),
// which yields the same bytes as golang.org/x/crypto/curve25519 — chosen so the
// client pulls in no new dependency and stays fully offline.
func x25519Shared(myPriv, peerPub []byte) ([]byte, error) {
	c := ecdh.X25519()
	priv, err := c.NewPrivateKey(myPriv)
	if err != nil {
		return nil, fmt.Errorf("e2ee: bad private key: %w", err)
	}
	pub, err := c.NewPublicKey(peerPub)
	if err != nil {
		return nil, fmt.Errorf("e2ee: bad peer public key: %w", err)
	}
	return priv.ECDH(pub)
}

// deriveGCMKey = SHA256(shared || salt || "Key").
func deriveGCMKey(shared, salt []byte) []byte {
	h := sha256.New()
	h.Write(shared)
	h.Write(salt)
	h.Write([]byte("Key"))
	return h.Sum(nil)
}

func newGCM(shared, salt []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(deriveGCMKey(shared, salt))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// GenerateE2EEKeyPair returns a fresh X25519 (private, public) pair, both
// 32 bytes, for tests and local key setup.
func GenerateE2EEKeyPair() (priv, pub []byte, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return k.Bytes(), k.PublicKey().Bytes(), nil
}

// EncryptE2EEMessage encrypts plaintext (a JSON object such as {"text":"hi"})
// for a 1-on-1 E2EE message and returns the 5 Message.chunks. myPriv is our
// 32-byte X25519 private key, peerPub the peer's public key (from
// negotiateE2EEPublicKey). meta supplies the from_/to mids, key ids,
// e2eeVersion and contentType that LINE binds into the GCM AAD.
func EncryptE2EEMessage(plaintext, myPriv, peerPub []byte, meta E2EEMeta) ([][]byte, error) {
	shared, err := x25519Shared(myPriv, peerPub)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, e2eeSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	gcm, err := newGCM(shared, salt)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, e2eeNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ciphertext := gcm.Seal(nil, nonce, plaintext, buildE2EEAAD(meta))
	return [][]byte{
		salt,
		ciphertext,
		nonce,
		i32be(meta.SenderKeyID),
		i32be(meta.ReceiverKeyID),
	}, nil
}

// DecryptE2EEMessage reverses EncryptE2EEMessage. myPriv is our private key,
// peerPub the sender's public key; X25519 symmetry makes the shared secret
// identical to the sender's, so the GCM key matches. meta must describe the
// message as received (from_ = sender, to = us) so the AAD matches; the key ids
// in meta should equal chunk[3]/chunk[4].
func DecryptE2EEMessage(chunks [][]byte, myPriv, peerPub []byte, meta E2EEMeta) ([]byte, error) {
	if len(chunks) != 5 {
		return nil, fmt.Errorf("e2ee: expected 5 chunks, got %d", len(chunks))
	}
	salt, ciphertext, nonce := chunks[0], chunks[1], chunks[2]
	if len(nonce) != e2eeNonceLen {
		return nil, fmt.Errorf("e2ee: nonce chunk is %d bytes, want %d", len(nonce), e2eeNonceLen)
	}
	shared, err := x25519Shared(myPriv, peerPub)
	if err != nil {
		return nil, err
	}
	gcm, err := newGCM(shared, salt)
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, buildE2EEAAD(meta))
	if err != nil {
		return nil, fmt.Errorf("e2ee: GCM open failed: %w", err)
	}
	return plaintext, nil
}

// ChunkKeyIDs extracts the sender/receiver key ids from chunks[3]/chunks[4].
func ChunkKeyIDs(chunks [][]byte) (senderKeyID, receiverKeyID int32, err error) {
	if len(chunks) != 5 {
		return 0, 0, fmt.Errorf("e2ee: expected 5 chunks, got %d", len(chunks))
	}
	if len(chunks[3]) != 4 || len(chunks[4]) != 4 {
		return 0, 0, fmt.Errorf("e2ee: keyId chunks must be 4 bytes each")
	}
	return int32(binary.BigEndian.Uint32(chunks[3])), int32(binary.BigEndian.Uint32(chunks[4])), nil
}

func i32be(v int32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, uint32(v))
	return b
}
