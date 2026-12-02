// Package line implements the LINE Android app's Thrift wire structs.
//
// Field IDs and types are taken verbatim from static analysis of
// LINE 26.11.0 (jp.naver.line.android, versionCode 261100124):
//
//	Message            cb8/od.java
//	sendMessage_args   cb8/eo.java
//	LoginRequest       cb8/hd.java
//	LoginResult        cb8/id.java
//	RSAKey             cb8/ef.java
//	SyncRequest        cb8/nh.java
//	SyncResponse       cb8/oh.java
//	OperationResponse  cb8/ee.java
//	Operation          cb8/de.java
//	OpType enum        cb8/ce.java
//
// Wire format: Apache Thrift Compact Protocol (protocol id 0x82), the same
// protocol LINE's hh8/b.java implements. Encoding these structs with the
// stock apache/thrift TCompactProtocol therefore produces byte-identical
// output to the LINE app, which is what the offline validation checks.
package line

import (
	"context"
	"fmt"

	"github.com/apache/thrift/lib/go/thrift"
)

// ---------------------------------------------------------------------------
// Enums
// ---------------------------------------------------------------------------

// MIDType is Message.toType (cb8/od.java field 3).
type MIDType int32

const (
	MIDUser       MIDType = 0
	MIDRoom       MIDType = 1
	MIDGroup      MIDType = 2
	MIDSquareChat MIDType = 5
)

// ContentType is Message.contentType (field 15).
type ContentType int32

const (
	ContentNone    ContentType = 0 // text
	ContentImage   ContentType = 1
	ContentVideo   ContentType = 2
	ContentAudio   ContentType = 3
	ContentSticker ContentType = 7
)

// OpType is Operation.type (cb8/ce.java).
type OpType int32

const (
	OpSendMessage           OpType = 25
	OpReceiveMessage        OpType = 26
	OpSendMessageReceipt    OpType = 27
	OpReceiveMessageReceipt OpType = 28
	OpSendChatChecked       OpType = 40
	OpSendContent           OpType = 43
	OpNotifiedReadMessage   OpType = 55
	OpNotifiedTyping        OpType = 62
	OpFailedSendMessage     OpType = 54
	OpDestroyMessage        OpType = 64
	OpNotifiedDestroyMsg    OpType = 65
)

// LoginType is LoginRequest.type (cb8/kd.java).
type LoginType int32

const (
	LoginIDCredential LoginType = 0
	LoginQRCode       LoginType = 1
	LoginEE           LoginType = 2
)

// ---------------------------------------------------------------------------
// Message (cb8/od.java)
// ---------------------------------------------------------------------------

type Message struct {
	From                      string            // 1  string
	To                        string            // 2  string
	ToType                    MIDType           // 3  i32
	ID                        string            // 4  string
	CreatedTime               int64             // 5  i64
	DeliveredTime             int64             // 6  i64
	Text                      string            // 10 string
	HasContent                bool              // 14 bool
	ContentType               ContentType       // 15 i32
	ContentPreview            []byte            // 17 binary
	ContentMetadata           map[string]string // 18 map<string,string>
	SessionID                 int8              // 19 byte
	Chunks                    [][]byte          // 20 list<binary>  (E2EE ciphertext)
	RelatedMessageID          string            // 21 string
	MessageRelationType       int32             // 22 i32
	ReadCount                 int32             // 23 i32
	RelatedMessageServiceCode int32             // 24 i32
	AppExtensionType          int32             // 25 i32
	// 27 reactions, 28 updatedTime: read-only server fields, omitted on send.

	set map[int16]bool // which fields were explicitly set (for optional semantics)
}

func (m *Message) isSet(id int16) bool { return m.set != nil && m.set[id] }

// Set marks a field id present. Use when a zero value must still be written.
func (m *Message) markSet(id int16) {
	if m.set == nil {
		m.set = map[int16]bool{}
	}
	m.set[id] = true
}

func (m *Message) Write(ctx context.Context, p thrift.TProtocol) error {
	if err := p.WriteStructBegin(ctx, "Message"); err != nil {
		return err
	}
	w := fieldWriter{ctx: ctx, p: p}
	// 1 from_ : only when non-empty (sender is filled by server on send)
	if m.From != "" {
		w.str(1, m.From)
	}
	w.str(2, m.To)
	w.i32(3, int32(m.ToType))
	if m.ID != "" {
		w.str(4, m.ID)
	}
	if m.CreatedTime != 0 {
		w.i64(5, m.CreatedTime)
	}
	if m.DeliveredTime != 0 {
		w.i64(6, m.DeliveredTime)
	}
	if m.Text != "" {
		w.str(10, m.Text)
	}
	w.boolean(14, m.HasContent)
	w.i32(15, int32(m.ContentType))
	if m.ContentPreview != nil {
		w.bin(17, m.ContentPreview)
	}
	if m.ContentMetadata != nil {
		if err := w.mapStrStr(18, m.ContentMetadata); err != nil {
			return err
		}
	}
	if m.SessionID != 0 || m.isSet(19) {
		w.b(19, m.SessionID)
	}
	if m.Chunks != nil {
		if err := w.listBin(20, m.Chunks); err != nil {
			return err
		}
	}
	if m.RelatedMessageID != "" {
		w.str(21, m.RelatedMessageID)
		w.i32(22, m.MessageRelationType)
	}
	if w.err != nil {
		return w.err
	}
	if err := p.WriteFieldStop(ctx); err != nil {
		return err
	}
	return p.WriteStructEnd(ctx)
}

func (m *Message) Read(ctx context.Context, p thrift.TProtocol) error {
	if _, err := p.ReadStructBegin(ctx); err != nil {
		return err
	}
	for {
		_, typ, id, err := p.ReadFieldBegin(ctx)
		if err != nil {
			return err
		}
		if typ == thrift.STOP {
			break
		}
		switch id {
		case 1:
			m.From, err = p.ReadString(ctx)
		case 2:
			m.To, err = p.ReadString(ctx)
		case 3:
			var v int32
			v, err = p.ReadI32(ctx)
			m.ToType = MIDType(v)
		case 4:
			m.ID, err = p.ReadString(ctx)
		case 5:
			m.CreatedTime, err = p.ReadI64(ctx)
		case 6:
			m.DeliveredTime, err = p.ReadI64(ctx)
		case 10:
			m.Text, err = p.ReadString(ctx)
		case 14:
			m.HasContent, err = p.ReadBool(ctx)
		case 15:
			var v int32
			v, err = p.ReadI32(ctx)
			m.ContentType = ContentType(v)
		case 17:
			m.ContentPreview, err = p.ReadBinary(ctx)
		case 18:
			m.ContentMetadata, err = readMapStrStr(ctx, p)
		case 19:
			m.SessionID, err = p.ReadByte(ctx)
			m.markSet(19)
		case 20:
			m.Chunks, err = readListBin(ctx, p)
		case 21:
			m.RelatedMessageID, err = p.ReadString(ctx)
		case 22:
			m.MessageRelationType, err = p.ReadI32(ctx)
		case 23:
			m.ReadCount, err = p.ReadI32(ctx)
		case 24:
			m.RelatedMessageServiceCode, err = p.ReadI32(ctx)
		case 25:
			m.AppExtensionType, err = p.ReadI32(ctx)
		default:
			err = p.Skip(ctx, typ)
		}
		if err != nil {
			return err
		}
		if err = p.ReadFieldEnd(ctx); err != nil {
			return err
		}
	}
	return p.ReadStructEnd(ctx)
}

// ---------------------------------------------------------------------------
// sendMessage_args (cb8/eo.java):  sendMessage(1: i32 seq, 2: Message message)
// ---------------------------------------------------------------------------

type SendMessageArgs struct {
	Seq     int32
	Message *Message
}

func (a *SendMessageArgs) Write(ctx context.Context, p thrift.TProtocol) error {
	if err := p.WriteStructBegin(ctx, "sendMessage_args"); err != nil {
		return err
	}
	w := fieldWriter{ctx: ctx, p: p}
	w.i32(1, a.Seq)
	if w.err != nil {
		return w.err
	}
	if err := p.WriteFieldBegin(ctx, "message", thrift.STRUCT, 2); err != nil {
		return err
	}
	if err := a.Message.Write(ctx, p); err != nil {
		return err
	}
	if err := p.WriteFieldEnd(ctx); err != nil {
		return err
	}
	if err := p.WriteFieldStop(ctx); err != nil {
		return err
	}
	return p.WriteStructEnd(ctx)
}

// ---------------------------------------------------------------------------
// RSAKey (cb8/ef.java)
// ---------------------------------------------------------------------------

type RSAKey struct {
	Keynm      string // 1
	Nvalue     string // 2
	Evalue     string // 3
	SessionKey string // 4
}

func (k *RSAKey) Read(ctx context.Context, p thrift.TProtocol) error {
	return readStruct(ctx, p, func(id int16, typ thrift.TType) (bool, error) {
		var err error
		switch id {
		case 1:
			k.Keynm, err = p.ReadString(ctx)
		case 2:
			k.Nvalue, err = p.ReadString(ctx)
		case 3:
			k.Evalue, err = p.ReadString(ctx)
		case 4:
			k.SessionKey, err = p.ReadString(ctx)
		default:
			return false, nil
		}
		return true, err
	})
}

// ---------------------------------------------------------------------------
// LoginRequest (cb8/hd.java)
// ---------------------------------------------------------------------------

type LoginRequest struct {
	Type             LoginType // 1
	IdentityProvider int32     // 2
	Identifier       string    // 3
	Password         string    // 4  (RSA-encrypted credential)
	KeepLoggedIn     bool      // 5
	AccessLocation   string    // 6
	SystemName       string    // 7
	Certificate      string    // 8
	Verifier         string    // 9
	Secret           []byte    // 10 (E2EE public key)
	E2EEVersion      int32     // 11
	ModelName        string    // 12
}

func (r *LoginRequest) Write(ctx context.Context, p thrift.TProtocol) error {
	if err := p.WriteStructBegin(ctx, "LoginRequest"); err != nil {
		return err
	}
	w := fieldWriter{ctx: ctx, p: p}
	w.i32(1, int32(r.Type))
	w.i32(2, r.IdentityProvider)
	w.str(3, r.Identifier)
	w.str(4, r.Password)
	w.boolean(5, r.KeepLoggedIn)
	if r.AccessLocation != "" {
		w.str(6, r.AccessLocation)
	}
	w.str(7, r.SystemName)
	if r.Certificate != "" {
		w.str(8, r.Certificate)
	}
	if r.Verifier != "" {
		w.str(9, r.Verifier)
	}
	if r.Secret != nil {
		w.bin(10, r.Secret)
	}
	if r.E2EEVersion != 0 {
		w.i32(11, r.E2EEVersion)
	}
	if r.ModelName != "" {
		w.str(12, r.ModelName)
	}
	if w.err != nil {
		return w.err
	}
	if err := p.WriteFieldStop(ctx); err != nil {
		return err
	}
	return p.WriteStructEnd(ctx)
}

// ---------------------------------------------------------------------------
// LoginResult (cb8/id.java)
// ---------------------------------------------------------------------------

type LoginResult struct {
	AuthToken          string // 1
	Certificate        string // 2
	Verifier           string // 3
	PinCode            string // 4
	Type               int32  // 5
	LastPrimaryBind    int64  // 6
	DisplayMessage     string // 7
	Mid                string // 10
}

func (r *LoginResult) Read(ctx context.Context, p thrift.TProtocol) error {
	return readStruct(ctx, p, func(id int16, typ thrift.TType) (bool, error) {
		var err error
		switch id {
		case 1:
			r.AuthToken, err = p.ReadString(ctx)
		case 2:
			r.Certificate, err = p.ReadString(ctx)
		case 3:
			r.Verifier, err = p.ReadString(ctx)
		case 4:
			r.PinCode, err = p.ReadString(ctx)
		case 5:
			r.Type, err = p.ReadI32(ctx)
		case 6:
			r.LastPrimaryBind, err = p.ReadI64(ctx)
		case 7:
			r.DisplayMessage, err = p.ReadString(ctx)
		case 10:
			r.Mid, err = p.ReadString(ctx)
		default:
			return false, nil
		}
		return true, err
	})
}

// ---------------------------------------------------------------------------
// SyncRequest (cb8/nh.java)
// ---------------------------------------------------------------------------

type SyncRequest struct {
	LastRevision           int64           // 1
	Count                  int32           // 2
	LastGlobalRevision     int64           // 3
	LastIndividualRevision int64           // 4
	FullSyncRequestReason  int32           // 5
	LastPartialFullSyncs   map[int32]int64 // 6
}

func (r *SyncRequest) Write(ctx context.Context, p thrift.TProtocol) error {
	if err := p.WriteStructBegin(ctx, "SyncRequest"); err != nil {
		return err
	}
	w := fieldWriter{ctx: ctx, p: p}
	w.i64(1, r.LastRevision)
	w.i32(2, r.Count)
	if r.LastGlobalRevision != 0 {
		w.i64(3, r.LastGlobalRevision)
	}
	if r.LastIndividualRevision != 0 {
		w.i64(4, r.LastIndividualRevision)
	}
	if w.err != nil {
		return w.err
	}
	if err := p.WriteFieldStop(ctx); err != nil {
		return err
	}
	return p.WriteStructEnd(ctx)
}

// ---------------------------------------------------------------------------
// Operation (cb8/de.java) and the sync response chain
// ---------------------------------------------------------------------------

type Operation struct {
	Revision    int64   // 1
	CreatedTime int64   // 2
	Type        OpType  // 3
	ReqSeq      int32   // 4
	Checksum    string  // 5
	Status      int32   // 7
	Param1      string  // 10
	Param2      string  // 11
	Param3      string  // 12
	Message     *Message // 20
}

func (o *Operation) Read(ctx context.Context, p thrift.TProtocol) error {
	return readStruct(ctx, p, func(id int16, typ thrift.TType) (bool, error) {
		var err error
		switch id {
		case 1:
			o.Revision, err = p.ReadI64(ctx)
		case 2:
			o.CreatedTime, err = p.ReadI64(ctx)
		case 3:
			var v int32
			v, err = p.ReadI32(ctx)
			o.Type = OpType(v)
		case 4:
			o.ReqSeq, err = p.ReadI32(ctx)
		case 5:
			o.Checksum, err = p.ReadString(ctx)
		case 7:
			o.Status, err = p.ReadI32(ctx)
		case 10:
			o.Param1, err = p.ReadString(ctx)
		case 11:
			o.Param2, err = p.ReadString(ctx)
		case 12:
			o.Param3, err = p.ReadString(ctx)
		case 20:
			o.Message = &Message{}
			err = o.Message.Read(ctx, p)
		default:
			return false, nil
		}
		return true, err
	})
}

type OperationResponse struct {
	Operations []*Operation // 1
	HasMoreOps bool         // 2
}

func (r *OperationResponse) Read(ctx context.Context, p thrift.TProtocol) error {
	return readStruct(ctx, p, func(id int16, typ thrift.TType) (bool, error) {
		var err error
		switch id {
		case 1:
			_, size, e := p.ReadListBegin(ctx)
			if e != nil {
				return true, e
			}
			for i := 0; i < size; i++ {
				op := &Operation{}
				if e := op.Read(ctx, p); e != nil {
					return true, e
				}
				r.Operations = append(r.Operations, op)
			}
			err = p.ReadListEnd(ctx)
		case 2:
			r.HasMoreOps, err = p.ReadBool(ctx)
		default:
			return false, nil
		}
		return true, err
	})
}

type SyncResponse struct {
	OperationResponse *OperationResponse // 1
	FullSyncResponse  *FullSyncResponse  // 2 (present when a full sync is required)
	// 3 partialFullSyncResponse: skipped for now.
}

// FullSyncResponse (cb8) — returned when lastRevision is stale (e.g. 0). Field 2
// carries the current global revision to resume incremental sync from.
type FullSyncResponse struct {
	Revision int64 // 2 — resume lastRevision from here
}

func (r *FullSyncResponse) Read(ctx context.Context, p thrift.TProtocol) error {
	return readStruct(ctx, p, func(id int16, typ thrift.TType) (bool, error) {
		var err error
		switch id {
		case 2:
			r.Revision, err = p.ReadI64(ctx)
		default:
			return false, nil
		}
		return true, err
	})
}

func (r *SyncResponse) Read(ctx context.Context, p thrift.TProtocol) error {
	return readStruct(ctx, p, func(id int16, typ thrift.TType) (bool, error) {
		var err error
		switch id {
		case 1:
			r.OperationResponse = &OperationResponse{}
			err = r.OperationResponse.Read(ctx, p)
		case 2:
			r.FullSyncResponse = &FullSyncResponse{}
			err = r.FullSyncResponse.Read(ctx, p)
		default:
			return false, nil
		}
		return true, err
	})
}

var _ = fmt.Sprintf
