// Friend-add Thrift structs for LINE 26.11.0 (TalkService / FriendService).
//
// Field IDs and types are taken verbatim from static analysis of the obfuscated
// Thrift classes in jadx-out, cross-checked against real captured traffic in
// captures/interactive-capture.log. Source classes (new hh8.c("name",(byte)type,id)):
//
//	ContactIdentifier (union)              cz6/u1.java
//	FindContactBySearchIdOrTicketV3Request cz6/v1.java   (= ..._args.request, cz6/x4.java field 1)
//	GetContactV3Response                   cz6/r2.java   (= ..._result.success, cz6/y4.java/w4.java field 0)
//	TargetProfileDetail                    cz6/o6.java
//	AddFriendByMidRequest                  cz6/a.java    (= addFriendByMid_args.request, cz6/l4.java)
//	AddFriendByMidResponse                 cz6/b.java    (empty struct)
//	AddFriendTracking                      cz6/c.java
//	FindContactByPhoneV3Request            cz6/t1.java
//	UserTicket                             cb8/wp.java   (reissueUserTicket / getUserTicket result)
package line

import (
	"context"
	"fmt"

	"github.com/apache/thrift/lib/go/thrift"
)

// UserType is GetContactV3Response.userType (cz6/r2.java field 2, i32 enum).
// Captures show USER for a normal account.
type UserType int32

const (
	UserTypeUser UserType = 0
)

// ---------------------------------------------------------------------------
// ContactIdentifier — the `identifier` union (cz6/u1.java)
//
//	union ContactIdentifier { 1: string searchId; 2: string ticket }
//
// A Thrift union serializes as a struct that carries exactly one of its fields
// followed by STOP. Captures:
//
//	identifier:<u1 searchId:dummyid01>   (add by LINE ID)
//	identifier:<u1 ticket:dummyticket>    (add by QR; QR link = https://line.me/ti/p/<ticket>)
// ---------------------------------------------------------------------------

// IdentifierKind is the discriminator of ContactIdentifier.
type IdentifierKind int8

const (
	IdentifierNone     IdentifierKind = 0
	IdentifierSearchID IdentifierKind = 1 // field 1
	IdentifierTicket   IdentifierKind = 2 // field 2
)

type ContactIdentifier struct {
	kind     IdentifierKind
	SearchID string // field 1
	Ticket   string // field 2
}

// SearchIDIdentifier builds the "add by ID" union arm.
func SearchIDIdentifier(id string) *ContactIdentifier {
	return &ContactIdentifier{kind: IdentifierSearchID, SearchID: id}
}

// TicketIdentifier builds the "add by QR/ticket" union arm.
func TicketIdentifier(ticket string) *ContactIdentifier {
	return &ContactIdentifier{kind: IdentifierTicket, Ticket: ticket}
}

// Kind reports which arm of the union is set.
func (u *ContactIdentifier) Kind() IdentifierKind { return u.kind }

func (u *ContactIdentifier) Write(ctx context.Context, p thrift.TProtocol) error {
	if err := p.WriteStructBegin(ctx, "ContactIdentifier"); err != nil {
		return err
	}
	w := fieldWriter{ctx: ctx, p: p}
	switch u.kind {
	case IdentifierSearchID:
		w.str(1, u.SearchID)
	case IdentifierTicket:
		w.str(2, u.Ticket)
	default:
		return fmt.Errorf("line: ContactIdentifier union has no field set")
	}
	if w.err != nil {
		return w.err
	}
	if err := p.WriteFieldStop(ctx); err != nil {
		return err
	}
	return p.WriteStructEnd(ctx)
}

func (u *ContactIdentifier) Read(ctx context.Context, p thrift.TProtocol) error {
	return readStruct(ctx, p, func(id int16, typ thrift.TType) (bool, error) {
		var err error
		switch id {
		case 1:
			u.SearchID, err = p.ReadString(ctx)
			u.kind = IdentifierSearchID
		case 2:
			u.Ticket, err = p.ReadString(ctx)
			u.kind = IdentifierTicket
		default:
			return false, nil
		}
		return true, err
	})
}

// ---------------------------------------------------------------------------
// FindContactBySearchIdOrTicketV3Request (cz6/v1.java)
//
//	struct { 1: ContactIdentifier identifier }
// ---------------------------------------------------------------------------

type FindContactBySearchIdOrTicketV3Request struct {
	Identifier *ContactIdentifier // 1
}

func (r *FindContactBySearchIdOrTicketV3Request) Write(ctx context.Context, p thrift.TProtocol) error {
	if err := p.WriteStructBegin(ctx, "FindContactBySearchIdOrTicketV3Request"); err != nil {
		return err
	}
	w := fieldWriter{ctx: ctx, p: p}
	if r.Identifier != nil {
		w.structField(1, r.Identifier)
	}
	if w.err != nil {
		return w.err
	}
	if err := p.WriteFieldStop(ctx); err != nil {
		return err
	}
	return p.WriteStructEnd(ctx)
}

func (r *FindContactBySearchIdOrTicketV3Request) Read(ctx context.Context, p thrift.TProtocol) error {
	return readStruct(ctx, p, func(id int16, typ thrift.TType) (bool, error) {
		var err error
		switch id {
		case 1:
			r.Identifier = &ContactIdentifier{}
			err = r.Identifier.Read(ctx, p)
		default:
			return false, nil
		}
		return true, err
	})
}

// ---------------------------------------------------------------------------
// TargetProfileDetail (cz6/o6.java) — subset carried by GetContactV3Response.
// Full struct has 11 fields; we model the ones named in the task.
// ---------------------------------------------------------------------------

type TargetProfileDetail struct {
	SnapshotTimeMillis int64  // 1  i64
	ProfileName        string // 2  string
	PicturePath        string // 3  string
	MusicProfile       string // 5  string (JSON)
}

func (d *TargetProfileDetail) Write(ctx context.Context, p thrift.TProtocol) error {
	if err := p.WriteStructBegin(ctx, "TargetProfileDetail"); err != nil {
		return err
	}
	w := fieldWriter{ctx: ctx, p: p}
	if d.SnapshotTimeMillis != 0 {
		w.i64(1, d.SnapshotTimeMillis)
	}
	w.str(2, d.ProfileName)
	w.str(3, d.PicturePath)
	if d.MusicProfile != "" {
		w.str(5, d.MusicProfile)
	}
	if w.err != nil {
		return w.err
	}
	if err := p.WriteFieldStop(ctx); err != nil {
		return err
	}
	return p.WriteStructEnd(ctx)
}

func (d *TargetProfileDetail) Read(ctx context.Context, p thrift.TProtocol) error {
	return readStruct(ctx, p, func(id int16, typ thrift.TType) (bool, error) {
		var err error
		switch id {
		case 1:
			d.SnapshotTimeMillis, err = p.ReadI64(ctx)
		case 2:
			d.ProfileName, err = p.ReadString(ctx)
		case 3:
			d.PicturePath, err = p.ReadString(ctx)
		case 5:
			d.MusicProfile, err = p.ReadString(ctx)
		default:
			return false, nil
		}
		return true, err
	})
}

// ---------------------------------------------------------------------------
// GetContactV3Response (cz6/r2.java) — reply of both
// findContactBySearchIdOrTicketV3 and findContactByPhoneV3.
// ---------------------------------------------------------------------------

type GetContactV3Response struct {
	TargetUserMid       string               // 1  string
	UserType            UserType             // 2  i32
	TargetProfileDetail *TargetProfileDetail // 3  struct
	// 4 friendDetail, 5 blockDetail, 6 recommendationDetail,
	// 7 notificationSettingEntry: unions/structs, skipped.
}

func (r *GetContactV3Response) Write(ctx context.Context, p thrift.TProtocol) error {
	if err := p.WriteStructBegin(ctx, "GetContactV3Response"); err != nil {
		return err
	}
	w := fieldWriter{ctx: ctx, p: p}
	w.str(1, r.TargetUserMid)
	w.i32(2, int32(r.UserType))
	if r.TargetProfileDetail != nil {
		w.structField(3, r.TargetProfileDetail)
	}
	if w.err != nil {
		return w.err
	}
	if err := p.WriteFieldStop(ctx); err != nil {
		return err
	}
	return p.WriteStructEnd(ctx)
}

func (r *GetContactV3Response) Read(ctx context.Context, p thrift.TProtocol) error {
	return readStruct(ctx, p, func(id int16, typ thrift.TType) (bool, error) {
		var err error
		switch id {
		case 1:
			r.TargetUserMid, err = p.ReadString(ctx)
		case 2:
			var v int32
			v, err = p.ReadI32(ctx)
			r.UserType = UserType(v)
		case 3:
			r.TargetProfileDetail = &TargetProfileDetail{}
			err = r.TargetProfileDetail.Read(ctx, p)
		default:
			return false, nil
		}
		return true, err
	})
}

// ---------------------------------------------------------------------------
// AddFriendTracking (cz6/c.java)
//
//	struct { 1: string reference; 2: AddFriendTrackingMeta trackingMeta;
//	         3: union trackingMetaV2 }
//
// Captured reference is a JSON string:
//
//	reference:{"screen":"friendAdd:idSearch","spec":"native"}
//
// trackingMeta (2) and trackingMetaV2 (3) are nested structs/unions; the task
// says a bare reference string round-trips fine, so they are left unmodeled.
// ---------------------------------------------------------------------------

type AddFriendTracking struct {
	Reference string // 1  string (JSON)
}

func (t *AddFriendTracking) Write(ctx context.Context, p thrift.TProtocol) error {
	if err := p.WriteStructBegin(ctx, "AddFriendTracking"); err != nil {
		return err
	}
	w := fieldWriter{ctx: ctx, p: p}
	if t.Reference != "" {
		w.str(1, t.Reference)
	}
	if w.err != nil {
		return w.err
	}
	if err := p.WriteFieldStop(ctx); err != nil {
		return err
	}
	return p.WriteStructEnd(ctx)
}

func (t *AddFriendTracking) Read(ctx context.Context, p thrift.TProtocol) error {
	return readStruct(ctx, p, func(id int16, typ thrift.TType) (bool, error) {
		var err error
		switch id {
		case 1:
			t.Reference, err = p.ReadString(ctx)
		default:
			return false, nil
		}
		return true, err
	})
}

// ---------------------------------------------------------------------------
// AddFriendByMidRequest (cz6/a.java)
//
//	struct { 1: i32 reqSeq; 2: string userMid; 3: AddFriendTracking tracking }
// ---------------------------------------------------------------------------

type AddFriendByMidRequest struct {
	ReqSeq   int32              // 1  i32
	UserMid  string             // 2  string
	Tracking *AddFriendTracking // 3  struct
}

func (r *AddFriendByMidRequest) Write(ctx context.Context, p thrift.TProtocol) error {
	if err := p.WriteStructBegin(ctx, "AddFriendByMidRequest"); err != nil {
		return err
	}
	w := fieldWriter{ctx: ctx, p: p}
	w.i32(1, r.ReqSeq)
	w.str(2, r.UserMid)
	if r.Tracking != nil {
		w.structField(3, r.Tracking)
	}
	if w.err != nil {
		return w.err
	}
	if err := p.WriteFieldStop(ctx); err != nil {
		return err
	}
	return p.WriteStructEnd(ctx)
}

func (r *AddFriendByMidRequest) Read(ctx context.Context, p thrift.TProtocol) error {
	return readStruct(ctx, p, func(id int16, typ thrift.TType) (bool, error) {
		var err error
		switch id {
		case 1:
			r.ReqSeq, err = p.ReadI32(ctx)
		case 2:
			r.UserMid, err = p.ReadString(ctx)
		case 3:
			r.Tracking = &AddFriendTracking{}
			err = r.Tracking.Read(ctx, p)
		default:
			return false, nil
		}
		return true, err
	})
}

// ---------------------------------------------------------------------------
// AddFriendByMidResponse (cz6/b.java) — empty struct on success.
// ---------------------------------------------------------------------------

type AddFriendByMidResponse struct{}

func (r *AddFriendByMidResponse) Write(ctx context.Context, p thrift.TProtocol) error {
	if err := p.WriteStructBegin(ctx, "AddFriendByMidResponse"); err != nil {
		return err
	}
	if err := p.WriteFieldStop(ctx); err != nil {
		return err
	}
	return p.WriteStructEnd(ctx)
}

func (r *AddFriendByMidResponse) Read(ctx context.Context, p thrift.TProtocol) error {
	return readStruct(ctx, p, func(id int16, typ thrift.TType) (bool, error) {
		return false, nil // no fields
	})
}

// ---------------------------------------------------------------------------
// FindContactByPhoneV3Request (cz6/t1.java)
//
//	struct { 1: string phone }   // E.164, e.g. +886912345678
//
// Server returns RejectedException(NOT_FOUND) if the target disabled
// phone-number discovery (observed in captures).
// ---------------------------------------------------------------------------

type FindContactByPhoneV3Request struct {
	Phone string // 1  string (E.164)
}

func (r *FindContactByPhoneV3Request) Write(ctx context.Context, p thrift.TProtocol) error {
	if err := p.WriteStructBegin(ctx, "FindContactByPhoneV3Request"); err != nil {
		return err
	}
	w := fieldWriter{ctx: ctx, p: p}
	w.str(1, r.Phone)
	if w.err != nil {
		return w.err
	}
	if err := p.WriteFieldStop(ctx); err != nil {
		return err
	}
	return p.WriteStructEnd(ctx)
}

func (r *FindContactByPhoneV3Request) Read(ctx context.Context, p thrift.TProtocol) error {
	return readStruct(ctx, p, func(id int16, typ thrift.TType) (bool, error) {
		var err error
		switch id {
		case 1:
			r.Phone, err = p.ReadString(ctx)
		default:
			return false, nil
		}
		return true, err
	})
}

// ---------------------------------------------------------------------------
// UserTicket (cb8/wp.java) — "my QR code" struct returned by
// reissueUserTicket / getUserTicket. Field IDs are non-contiguous (1, 10, 21).
// My QR content = https://line.me/ti/p/<UserTicket.ID>.
// ---------------------------------------------------------------------------

type UserTicket struct {
	ID             string // 1   string
	ExpirationTime int64  // 10  i64
	MaxUseCount    int32  // 21  i32
}

func (t *UserTicket) Write(ctx context.Context, p thrift.TProtocol) error {
	if err := p.WriteStructBegin(ctx, "UserTicket"); err != nil {
		return err
	}
	w := fieldWriter{ctx: ctx, p: p}
	w.str(1, t.ID)
	if t.ExpirationTime != 0 {
		w.i64(10, t.ExpirationTime)
	}
	if t.MaxUseCount != 0 {
		w.i32(21, t.MaxUseCount)
	}
	if w.err != nil {
		return w.err
	}
	if err := p.WriteFieldStop(ctx); err != nil {
		return err
	}
	return p.WriteStructEnd(ctx)
}

func (t *UserTicket) Read(ctx context.Context, p thrift.TProtocol) error {
	return readStruct(ctx, p, func(id int16, typ thrift.TType) (bool, error) {
		var err error
		switch id {
		case 1:
			t.ID, err = p.ReadString(ctx)
		case 10:
			t.ExpirationTime, err = p.ReadI64(ctx)
		case 21:
			t.MaxUseCount, err = p.ReadI32(ctx)
		default:
			return false, nil
		}
		return true, err
	})
}
