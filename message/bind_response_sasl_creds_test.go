package message

import "testing"

// TestBindResponseServerSaslCredentialsRoundTrips proves
// SetServerSaslCredentials actually reaches the wire: build a response,
// set it, marshal, unmarshal, and read it back via the (pre-existing)
// decode path.
func TestBindResponseServerSaslCredentialsRoundTrips(t *testing.T) {
	res := BindResponse{}
	res.SetResultCode(0)
	res.SetServerSaslCredentials([]byte{0x01, 0x02, 0x03})

	msg := NewLDAPMessageWithProtocolOp(res)
	msg.SetMessageID(1)

	out, err := msg.Write()
	if err != nil {
		t.Fatalf("Write: %v", err)
	}

	got, err := ReadLDAPMessage(NewBytes(0, out.Bytes()))
	if err != nil {
		t.Fatalf("ReadLDAPMessage: %v", err)
	}
	br, ok := got.ProtocolOp().(BindResponse)
	if !ok {
		t.Fatalf("ProtocolOp() = %T; want BindResponse", got.ProtocolOp())
	}
	if got, want := br.ServerSaslCredentials(), []byte{0x01, 0x02, 0x03}; string(got) != string(want) {
		t.Fatalf("ServerSaslCredentials = %x; want %x", got, want)
	}
}

// TestBindResponseServerSaslCredentialsOmittedWhenUnset proves a response
// that never calls SetServerSaslCredentials carries none (the field stays
// OPTIONAL per RFC 4511, e.g. for a simple bind's response).
func TestBindResponseServerSaslCredentialsOmittedWhenUnset(t *testing.T) {
	res := BindResponse{}
	res.SetResultCode(0)
	if creds := res.ServerSaslCredentials(); creds != nil {
		t.Fatalf("ServerSaslCredentials = %x; want nil before it was ever set", creds)
	}

	msg := NewLDAPMessageWithProtocolOp(res)
	msg.SetMessageID(1)
	out, err := msg.Write()
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	got, err := ReadLDAPMessage(NewBytes(0, out.Bytes()))
	if err != nil {
		t.Fatalf("ReadLDAPMessage: %v", err)
	}
	br := got.ProtocolOp().(BindResponse)
	if creds := br.ServerSaslCredentials(); creds != nil {
		t.Fatalf("round-tripped ServerSaslCredentials = %x; want nil", creds)
	}
}
