package message

import (
	"bytes"
	"encoding/asn1"
	"math"
	"testing"
)

// integerTestValues are the values on each side of every int32 byte-length
// boundary.
var integerTestValues = []int32{
	0, 1, 127, 128, 255, 256, 32767, 32768, 65535, 65536, math.MaxInt32,
	-1, -128, -129, -32768, -32769, math.MinInt32,
}

// writePrimitive returns the BER bytes that goldap writes for value.
func writePrimitive(tag int, value interface{}) []byte {
	size := SizePrimitiveSubBytes(tag, value)
	buf := NewBytes(size, make([]byte, size))
	buf.WritePrimitiveSubBytes(classUniversal, tag, value)
	return buf.Bytes()
}

func TestWriteINTEGERMatchesEncodingASN1(t *testing.T) {
	for _, v := range integerTestValues {
		want, err := asn1.Marshal(int64(v))
		if err != nil {
			t.Fatalf("asn1.Marshal(%d): %v", v, err)
		}
		if got := writePrimitive(tagInteger, INTEGER(v)); !bytes.Equal(got, want) {
			t.Errorf("INTEGER %d: wrote % x, want % x", v, got, want)
		}
	}
}

func TestWriteENUMERATEDMatchesEncodingASN1(t *testing.T) {
	for _, v := range integerTestValues {
		want, err := asn1.Marshal(asn1.Enumerated(v))
		if err != nil {
			t.Fatalf("asn1.Marshal(Enumerated(%d)): %v", v, err)
		}
		if got := writePrimitive(tagEnum, ENUMERATED(v)); !bytes.Equal(got, want) {
			t.Errorf("ENUMERATED %d: wrote % x, want % x", v, got, want)
		}
	}
}

func TestMessageIDRoundTrips(t *testing.T) {
	for _, id := range []int{0, 127, 128, 255, 256, 32768, math.MaxInt32} {
		msg := NewLDAPMessageWithProtocolOp(UnbindRequest{})
		msg.SetMessageID(id)
		out, err := msg.Write()
		if err != nil {
			t.Fatalf("message ID %d: Write: %v", id, err)
		}
		got, err := ReadLDAPMessage(NewBytes(0, out.Bytes()))
		if err != nil {
			t.Errorf("message ID %d: ReadLDAPMessage(% x): %v", id, out.Bytes(), err)
			continue
		}
		if got.MessageID().Int() != id {
			t.Errorf("message ID %d: read back %d", id, got.MessageID().Int())
		}
	}
}
