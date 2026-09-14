package message

import "testing"

// TestSaslCredentialsCredentialsRoundTrips proves Credentials() actually
// reaches the wire: build a BindRequest carrying SASL credentials, marshal,
// unmarshal, and read them back via AuthenticationSasl().Credentials() --
// the only path a server handling an incoming BindRequest has to reach
// them, since there is no public constructor for SaslCredentials.
func TestSaslCredentialsCredentialsRoundTrips(t *testing.T) {
	creds := OCTETSTRING([]byte{0x01, 0x02, 0x03})
	req := BindRequest{
		version: 3,
		name:    LDAPDN(""),
		authentication: SaslCredentials{
			mechanism:   LDAPString("GSS-SPNEGO"),
			credentials: creds.Pointer(),
		},
	}

	msg := NewLDAPMessageWithProtocolOp(req)
	msg.SetMessageID(1)

	out, err := msg.Write()
	if err != nil {
		t.Fatalf("Write: %v", err)
	}

	got, err := ReadLDAPMessage(NewBytes(0, out.Bytes()))
	if err != nil {
		t.Fatalf("ReadLDAPMessage: %v", err)
	}
	br, ok := got.ProtocolOp().(BindRequest)
	if !ok {
		t.Fatalf("ProtocolOp() = %T; want BindRequest", got.ProtocolOp())
	}
	if got, want := br.AuthenticationSasl().Credentials(), []byte{0x01, 0x02, 0x03}; string(got) != string(want) {
		t.Fatalf("Credentials = %x; want %x", got, want)
	}
}

// TestSaslCredentialsCredentialsNilWhenAbsent proves Credentials() returns
// nil for the first leg of a mechanism where the client sends only a
// mechanism name, no token yet (credentials is OPTIONAL per RFC 4511).
func TestSaslCredentialsCredentialsNilWhenAbsent(t *testing.T) {
	req := BindRequest{
		version: 3,
		name:    LDAPDN(""),
		authentication: SaslCredentials{
			mechanism: LDAPString("GSS-SPNEGO"),
		},
	}

	msg := NewLDAPMessageWithProtocolOp(req)
	msg.SetMessageID(1)
	out, err := msg.Write()
	if err != nil {
		t.Fatalf("Write: %v", err)
	}

	got, err := ReadLDAPMessage(NewBytes(0, out.Bytes()))
	if err != nil {
		t.Fatalf("ReadLDAPMessage: %v", err)
	}
	br := got.ProtocolOp().(BindRequest)
	if creds := br.AuthenticationSasl().Credentials(); creds != nil {
		t.Fatalf("Credentials = %x; want nil when absent", creds)
	}
}
