package line

import (
	"context"

	"github.com/apache/thrift/lib/go/thrift"
)

// fieldWriter is a small helper that writes Thrift fields and remembers the
// first error, so struct Write methods stay readable.
type fieldWriter struct {
	ctx context.Context
	p   thrift.TProtocol
	err error
}

func (w *fieldWriter) str(id int16, v string) {
	if w.err != nil {
		return
	}
	if w.err = w.p.WriteFieldBegin(w.ctx, "", thrift.STRING, id); w.err != nil {
		return
	}
	if w.err = w.p.WriteString(w.ctx, v); w.err != nil {
		return
	}
	w.err = w.p.WriteFieldEnd(w.ctx)
}

func (w *fieldWriter) bin(id int16, v []byte) {
	if w.err != nil {
		return
	}
	if w.err = w.p.WriteFieldBegin(w.ctx, "", thrift.STRING, id); w.err != nil {
		return
	}
	if w.err = w.p.WriteBinary(w.ctx, v); w.err != nil {
		return
	}
	w.err = w.p.WriteFieldEnd(w.ctx)
}

func (w *fieldWriter) i32(id int16, v int32) {
	if w.err != nil {
		return
	}
	if w.err = w.p.WriteFieldBegin(w.ctx, "", thrift.I32, id); w.err != nil {
		return
	}
	if w.err = w.p.WriteI32(w.ctx, v); w.err != nil {
		return
	}
	w.err = w.p.WriteFieldEnd(w.ctx)
}

func (w *fieldWriter) i64(id int16, v int64) {
	if w.err != nil {
		return
	}
	if w.err = w.p.WriteFieldBegin(w.ctx, "", thrift.I64, id); w.err != nil {
		return
	}
	if w.err = w.p.WriteI64(w.ctx, v); w.err != nil {
		return
	}
	w.err = w.p.WriteFieldEnd(w.ctx)
}

func (w *fieldWriter) b(id int16, v int8) {
	if w.err != nil {
		return
	}
	if w.err = w.p.WriteFieldBegin(w.ctx, "", thrift.BYTE, id); w.err != nil {
		return
	}
	if w.err = w.p.WriteByte(w.ctx, v); w.err != nil {
		return
	}
	w.err = w.p.WriteFieldEnd(w.ctx)
}

func (w *fieldWriter) boolean(id int16, v bool) {
	if w.err != nil {
		return
	}
	if w.err = w.p.WriteFieldBegin(w.ctx, "", thrift.BOOL, id); w.err != nil {
		return
	}
	if w.err = w.p.WriteBool(w.ctx, v); w.err != nil {
		return
	}
	w.err = w.p.WriteFieldEnd(w.ctx)
}

func (w *fieldWriter) mapStrStr(id int16, m map[string]string) error {
	if w.err != nil {
		return w.err
	}
	if err := w.p.WriteFieldBegin(w.ctx, "", thrift.MAP, id); err != nil {
		return err
	}
	if err := w.p.WriteMapBegin(w.ctx, thrift.STRING, thrift.STRING, len(m)); err != nil {
		return err
	}
	for k, v := range m {
		if err := w.p.WriteString(w.ctx, k); err != nil {
			return err
		}
		if err := w.p.WriteString(w.ctx, v); err != nil {
			return err
		}
	}
	if err := w.p.WriteMapEnd(w.ctx); err != nil {
		return err
	}
	return w.p.WriteFieldEnd(w.ctx)
}

// thriftStruct is anything that can serialize itself as a Thrift struct body.
// Every *Write method in this package satisfies it.
type thriftStruct interface {
	Write(ctx context.Context, p thrift.TProtocol) error
}

// structField writes a nested struct (type 12) as field id.
func (w *fieldWriter) structField(id int16, v thriftStruct) {
	if w.err != nil {
		return
	}
	if w.err = w.p.WriteFieldBegin(w.ctx, "", thrift.STRUCT, id); w.err != nil {
		return
	}
	if w.err = v.Write(w.ctx, w.p); w.err != nil {
		return
	}
	w.err = w.p.WriteFieldEnd(w.ctx)
}

// setI32 writes a set<i32> (Thrift type 14) as field id. LINE encodes
// E2EENegotiationResult.allowedTypes as a SET; Compact encodes SET and LIST
// identically on the wire.
func (w *fieldWriter) setI32(id int16, vals []int32) error {
	if w.err != nil {
		return w.err
	}
	if err := w.p.WriteFieldBegin(w.ctx, "", thrift.SET, id); err != nil {
		return err
	}
	if err := w.p.WriteSetBegin(w.ctx, thrift.I32, len(vals)); err != nil {
		return err
	}
	for _, v := range vals {
		if err := w.p.WriteI32(w.ctx, v); err != nil {
			return err
		}
	}
	if err := w.p.WriteSetEnd(w.ctx); err != nil {
		return err
	}
	return w.p.WriteFieldEnd(w.ctx)
}

func (w *fieldWriter) listBin(id int16, l [][]byte) error {
	if w.err != nil {
		return w.err
	}
	if err := w.p.WriteFieldBegin(w.ctx, "", thrift.LIST, id); err != nil {
		return err
	}
	if err := w.p.WriteListBegin(w.ctx, thrift.STRING, len(l)); err != nil {
		return err
	}
	for _, b := range l {
		if err := w.p.WriteBinary(w.ctx, b); err != nil {
			return err
		}
	}
	if err := w.p.WriteListEnd(w.ctx); err != nil {
		return err
	}
	return w.p.WriteFieldEnd(w.ctx)
}

// readStruct runs a per-field callback until STOP. The callback returns
// (handled, err); if handled is false the field is skipped.
func readStruct(ctx context.Context, p thrift.TProtocol, fn func(id int16, typ thrift.TType) (bool, error)) error {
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
		handled, err := fn(id, typ)
		if err != nil {
			return err
		}
		if !handled {
			if err := p.Skip(ctx, typ); err != nil {
				return err
			}
		}
		if err := p.ReadFieldEnd(ctx); err != nil {
			return err
		}
	}
	return p.ReadStructEnd(ctx)
}

func readMapStrStr(ctx context.Context, p thrift.TProtocol) (map[string]string, error) {
	_, _, size, err := p.ReadMapBegin(ctx)
	if err != nil {
		return nil, err
	}
	m := make(map[string]string, size)
	for i := 0; i < size; i++ {
		k, err := p.ReadString(ctx)
		if err != nil {
			return nil, err
		}
		v, err := p.ReadString(ctx)
		if err != nil {
			return nil, err
		}
		m[k] = v
	}
	return m, p.ReadMapEnd(ctx)
}

func readSetI32(ctx context.Context, p thrift.TProtocol) ([]int32, error) {
	_, size, err := p.ReadSetBegin(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]int32, 0, size)
	for i := 0; i < size; i++ {
		v, err := p.ReadI32(ctx)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, p.ReadSetEnd(ctx)
}

func readListBin(ctx context.Context, p thrift.TProtocol) ([][]byte, error) {
	_, size, err := p.ReadListBegin(ctx)
	if err != nil {
		return nil, err
	}
	out := make([][]byte, 0, size)
	for i := 0; i < size; i++ {
		b, err := p.ReadBinary(ctx)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, p.ReadListEnd(ctx)
}

// NewCompact returns a TCompactProtocol over an in-memory buffer, matching
// LINE's hh8/b.java (protocol id 0x82).
func NewCompactBuffer() (*thrift.TMemoryBuffer, thrift.TProtocol) {
	buf := thrift.NewTMemoryBuffer()
	proto := thrift.NewTCompactProtocolConf(buf, &thrift.TConfiguration{})
	return buf, proto
}
