package message

import "testing"

// TestFilterExtensibleMatchRoundTrips reads back each field of a SearchRequest's extensible match filter, with and without dnAttributes.
func TestFilterExtensibleMatchRoundTrips(t *testing.T) {
	for _, dn := range []BOOLEAN{false, true} {
		req := SearchRequest{
			baseObject: LDAPDN("dc=example,dc=com"),
			scope:      ENUMERATED(2),
			filter: FilterExtensibleMatch{
				matchingRule: MatchingRuleId("1.2.840.113556.1.4.803").Pointer(),
				type_:        AttributeDescription("userAccountControl").Pointer(),
				matchValue:   AssertionValue("2"),
				dnAttributes: dn,
			},
		}
		msg := NewLDAPMessageWithProtocolOp(req)
		msg.SetMessageID(1)
		out, err := msg.Write()
		if err != nil {
			t.Fatalf("dnAttributes=%v: Write: %v", dn, err)
		}

		got, err := ReadLDAPMessage(NewBytes(0, out.Bytes()))
		if err != nil {
			t.Fatalf("dnAttributes=%v: ReadLDAPMessage: %v", dn, err)
		}
		sr := got.ProtocolOp().(SearchRequest)
		f, ok := sr.Filter().(FilterExtensibleMatch)
		if !ok {
			t.Fatalf("dnAttributes=%v: Filter() = %T; want FilterExtensibleMatch", dn, sr.Filter())
		}
		if *f.MatchingRule() != "1.2.840.113556.1.4.803" || *f.Type_() != "userAccountControl" || f.MatchValue() != "2" || f.DnAttributes() != dn {
			t.Fatalf("got rule %q type %q value %q dnAttributes %v; want 1.2.840.113556.1.4.803, userAccountControl, 2, %v",
				*f.MatchingRule(), *f.Type_(), f.MatchValue(), f.DnAttributes(), dn)
		}
	}
}

// TestFilterExtensibleMatchWithoutOptionalFields reads a filter that carries only its match value.
func TestFilterExtensibleMatchWithoutOptionalFields(t *testing.T) {
	// extensibleMatch [9] { matchValue [3] "2" }
	b := NewBytes(0, []byte{0xa9, 0x03, 0x83, 0x01, 0x32})
	f, err := readFilterExtensibleMatch(b)
	if err != nil {
		t.Fatalf("readFilterExtensibleMatch: %v", err)
	}
	if f.MatchingRule() != nil || f.Type_() != nil || f.MatchValue() != "2" || f.DnAttributes() {
		t.Fatalf("got rule %v type %v value %q dnAttributes %v; want nil, nil, 2, false", f.MatchingRule(), f.Type_(), f.MatchValue(), f.DnAttributes())
	}
}
