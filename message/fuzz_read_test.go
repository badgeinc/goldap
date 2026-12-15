package message

// Decoder robustness. ReadLDAPMessage must not panic on any input. For input
// it accepts, the decoded message must round-trip (checkRoundTrip), and what
// Write gives for it must be the input itself, once the input is put in the
// one form that Write uses (canonicalBER). Anything else means the decoder
// accepted input while dropping or changing part of it.
//
// FuzzReadLDAPMessage checks this under `go test -fuzz`. TestReadMutatedMessages
// checks it on a fixed set of mutations under plain `go test`. The tests after
// them are regression tests for the decoder bugs those two found.

import (
	"bytes"
	"fmt"
	"math/rand"
	"runtime/debug"
	"strings"
	"testing"
)

// canonicalBER re-encodes a run of BER TLVs the way Write writes them:
// lengths in their shortest form, INTEGER and ENUMERATED contents without
// redundant leading octets, and no explicit dnAttributes FALSE (the DEFAULT)
// in an extensibleMatch.
func canonicalBER(b []byte, parent TagAndLength, depth int) ([]byte, error) {
	var out []byte
	for off := 0; off < len(b); {
		t, start, err := parseTagAndLength(b, off)
		if err != nil {
			return nil, err
		}
		if t.Length > len(b)-start {
			return nil, fmt.Errorf("contents truncated at offset %d", start)
		}
		content := b[start : start+t.Length]
		off = start + t.Length
		// An AbandonRequest is an INTEGER under an application tag.
		isInt := t.Class == classUniversal && (t.Tag == tagInteger || t.Tag == tagEnum) ||
			depth == 1 && t.Class == classApplication && t.Tag == TagAbandonRequest
		switch {
		case t.IsCompound:
			if content, err = canonicalBER(content, t, depth+1); err != nil {
				return nil, err
			}
		case isInt:
			for len(content) > 1 && (content[0] == 0x00 && content[1]&0x80 == 0 || content[0] == 0xff && content[1]&0x80 != 0) {
				content = content[1:]
			}
			if len(content) == 0 {
				content = []byte{0} // The reader takes an empty INTEGER as 0
			}
		case parent.Class == classContextSpecific && parent.Tag == TagFilterExtensibleMatch &&
			t.Class == classContextSpecific && t.Tag == TagMatchingRuleAssertionDnAttributes &&
			bytes.Equal(content, []byte{0}):
			continue
		}
		out = append(out, refTLV(t.Class, t.Tag, t.IsCompound, content)...)
	}
	return out, nil
}

// checkRead returns an error if ReadLDAPMessage panics on data, or accepts it
// and then breaks one of the invariants at the top of this file.
func checkRead(data []byte) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v\n%s", r, debug.Stack())
		}
	}()
	rd := NewBytes(0, data)
	m, readErr := ReadLDAPMessage(rd)
	if readErr != nil {
		return nil
	}
	if err := checkRoundTrip(m); err != nil {
		return fmt.Errorf("accepted as a %s that does not round-trip: %v", opName(m), err)
	}
	in, err := canonicalBER(data[:rd.offset], TagAndLength{}, 0)
	if err != nil {
		return fmt.Errorf("accepted as a %s, but is not well-formed BER: %v", opName(m), err)
	}
	if out := refMessage(m); !bytes.Equal(in, out) {
		return fmt.Errorf("accepted as a %s, but Write gives a different message:\n input % x\noutput % x", opName(m), clip(in), clip(out))
	}
	return nil
}

// readSeeds returns the vectors of read_test.go and read_error_test.go, and a
// few generated messages of each kind.
func readSeeds() [][]byte {
	var seeds [][]byte
	for _, test := range getLDAPMessageTestData() {
		seeds = append(seeds, test.bytes.bytes)
	}
	for _, test := range getLDAPMessageErrorTestData() {
		seeds = append(seeds, test.bytes.bytes)
	}
	g := &msgGen{rand.New(rand.NewSource(roundTripSeed))}
	for i := 0; i < 4*numProtocolOps; i++ {
		m := g.message(i % numProtocolOps)
		if out, err := m.Write(); err == nil && len(out.Bytes()) <= 2048 {
			seeds = append(seeds, out.Bytes())
		}
	}
	// A SearchRequest whose extensibleMatch has an explicit dnAttributes FALSE
	return append(seeds, []byte{0x30, 0x24, 0x02, 0x01, 0x01, 0x63, 0x1f, 0x04, 0x00, 0x0a, 0x01, 0x00, 0x0a, 0x01, 0x00, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x01, 0x01, 0x00,
		0xa9, 0x0c, 0x81, 0x01, 'r', 0x82, 0x01, 't', 0x83, 0x01, 'v', 0x84, 0x01, 0x00, 0x30, 0x00})
}

// mutate applies one to three random edits to a copy of b.
func mutate(r *rand.Rand, b []byte) []byte {
	out := append([]byte(nil), b...)
	for n := 1 + r.Intn(3); n > 0; n-- {
		if len(out) == 0 {
			out = append(out, byte(r.Intn(256)))
			continue
		}
		i := r.Intn(len(out))
		switch r.Intn(9) {
		case 0: // truncate
			out = out[:i]
		case 1: // flip a bit
			out[i] ^= 1 << uint(r.Intn(8))
		case 2: // replace a byte with an interesting value
			out[i] = []byte{0x00, 0x01, 0x7f, 0x80, 0x81, 0x82, 0x84, 0xff, 0x30, 0x04, 0x1f, 0x3f, 0xa0, 0xbf}[r.Intn(14)]
		case 3: // nudge a byte, which shifts lengths and tags by one
			out[i] += byte(r.Intn(3) - 1)
		case 4: // delete a byte
			out = append(out[:i], out[i+1:]...)
		case 5: // insert a byte
			out = append(out[:i], append([]byte{byte(r.Intn(256))}, out[i:]...)...)
		case 6: // duplicate a run
			j := i + r.Intn(len(out)-i+1)
			out = append(out[:j], append(append([]byte(nil), out[i:j]...), out[j:]...)...)
		case 7: // delete a run
			j := i + r.Intn(len(out)-i+1)
			out = append(out[:i], out[j:]...)
		case 8: // append
			out = append(out, byte(r.Intn(256)), byte(r.Intn(256)))
		}
	}
	return out
}

func FuzzReadLDAPMessage(f *testing.F) {
	for _, seed := range readSeeds() {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := checkRead(data); err != nil {
			t.Fatal(err)
		}
	})
}

func TestReadMutatedMessages(t *testing.T) {
	r := rand.New(rand.NewSource(roundTripSeed))
	seeds := readSeeds()
	for i, failures := 0, 0; i < 50000 && failures < 10; i++ {
		data := mutate(r, seeds[r.Intn(len(seeds))])
		if err := checkRead(data); err != nil {
			failures++
			t.Errorf("% x: %v", data, err)
		}
	}
}

// mustReject fails the test if ReadLDAPMessage accepts in.
func mustReject(t *testing.T, name string, in []byte) {
	t.Helper()
	if m, err := ReadLDAPMessage(NewBytes(0, in)); err == nil {
		t.Errorf("%s: % x: accepted as %#v", name, in, m.protocolOp)
	}
}

// parseTagAndLength once read bytes[offset] without checking that offset was
// in range, so an element expected after the end of the enclosing contents
// made ReadLDAPMessage panic.
func TestReadTruncatedInputReturnsError(t *testing.T) {
	for name, in := range map[string][]byte{
		"no bytes at all":                      {},
		"LDAPMessage with no messageID":        {0x30, 0x00},
		"messageID, then no protocolOp":        {0x30, 0x03, 0x02, 0x01, 0x01},
		"BindRequest with no components":       {0x30, 0x05, 0x02, 0x01, 0x01, 0x60, 0x00},
		"BindRequest with no authentication":   {0x30, 0x0a, 0x02, 0x01, 0x01, 0x60, 0x05, 0x02, 0x01, 0x03, 0x04, 0x00},
		"SearchRequest with no components":     {0x30, 0x05, 0x02, 0x01, 0x01, 0x63, 0x00},
		"ExtendedRequest with no requestName":  {0x30, 0x05, 0x02, 0x01, 0x01, 0x77, 0x00},
		"Control with no controlType":          {0x30, 0x09, 0x02, 0x01, 0x01, 0x42, 0x00, 0xa0, 0x02, 0x30, 0x00},
		"CompareRequest: AVA with no value":    {0x30, 0x0b, 0x02, 0x01, 0x01, 0x6e, 0x06, 0x04, 0x00, 0x30, 0x02, 0x04, 0x00},
		"SearchResultEntry: attribute no vals": {0x30, 0x0d, 0x02, 0x01, 0x01, 0x64, 0x08, 0x04, 0x00, 0x30, 0x04, 0x30, 0x02, 0x04, 0x00},
		"protocolOp: lone high-tag octet":      {0x30, 0x04, 0x02, 0x01, 0x01, 0x1f},
	} {
		mustReject(t, name, in)
	}
}

// parseBool once set an error for empty contents without returning, and went
// on to index bytes[0].
func TestReadEmptyBooleanReturnsError(t *testing.T) {
	for name, in := range map[string][]byte{
		"SearchRequest.typesOnly": {0x30, 0x1b, 0x02, 0x01, 0x01, 0x63, 0x16, 0x04, 0x00, 0x0a, 0x01, 0x00, 0x0a, 0x01, 0x00, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00,
			0x01, 0x00, // typesOnly BOOLEAN, zero length
			0x87, 0x02, 'c', 'n', 0x30, 0x00},
		"ModifyDNRequest.deleteoldrdn": {0x30, 0x0b, 0x02, 0x01, 0x01, 0x6c, 0x06, 0x04, 0x00, 0x04, 0x00, 0x01, 0x00},
		"Control.criticality":          {0x30, 0x0f, 0x02, 0x01, 0x01, 0x42, 0x00, 0xa0, 0x08, 0x30, 0x06, 0x04, 0x02, '1', '.', 0x01, 0x00},
	} {
		mustReject(t, name, in)
	}
}

// BindResponse.readComponents and ExtendedResponse.readComponents once dropped
// the error from LDAPResult.readComponents. If the failing element was the
// last one in the response, nothing was left over to trip the "data too long"
// check, and the response was accepted with whatever had been decoded so far.
func TestReadResponseWithMalformedResultReturnsError(t *testing.T) {
	for name, result := range map[string][]byte{
		"resultCode not in the enumeration, nothing after it": {0x0a, 0x01, 0x09},
		"matchedDN missing its contents":                      {0x0a, 0x01, 0x00, 0x04, 0x05},
		"diagnosticMessage with a context tag":                {0x0a, 0x01, 0x00, 0x04, 0x00, 0x84, 0x00},
		"diagnosticMessage missing its contents":              {0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x01},
		"referral with no URI":                                {0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00, 0xa3, 0x00},
	} {
		mustReject(t, "BindResponse: "+name, refSeq(refInt(1), refTLV(refApp, TagBindResponse, true, result)))
		mustReject(t, "ExtendedResponse: "+name, refSeq(refInt(1), refTLV(refApp, TagExtendedResponse, true, result)))
	}
}

// The reader recurses once per level of nesting, and on an error it copies the
// error text once per level on the way out. With no limit on the depth, a
// 3.5 MB SearchRequest of nested NOT filters overflowed the stack, which
// recover() cannot catch, and a malformed 64 KB one took 30 s of CPU to reject.
func TestReadNestingDepthLimit(t *testing.T) {
	// The LDAPMessage and the SearchRequest are the two levels above the filter.
	const maxFilterDepth = maxNestingDepth - 2
	search := func(tag, depth int) []byte {
		filter := refOctetsTagged(refCtx, TagFilterPresent, "cn")
		for i := 0; i < depth; i++ {
			filter = refTLV(refCtx, tag, true, filter)
		}
		return refSeq(refInt(1), refTLV(refApp, TagSearchRequest, true,
			refOctets(""), refEnum(0), refEnum(0), refInt(0), refInt(0), refBool(false), filter, refSeq()))
	}
	for _, tag := range []int{TagFilterAnd, TagFilterOr, TagFilterNot} {
		if _, err := ReadLDAPMessage(NewBytes(0, search(tag, maxFilterDepth))); err != nil {
			t.Errorf("filter [%d] nested %d deep, the most the limit allows: %v", tag, maxFilterDepth, err)
		}
		_, err := ReadLDAPMessage(NewBytes(0, search(tag, maxFilterDepth+1)))
		if want := fmt.Sprintf("nested more than %d levels deep", maxNestingDepth); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("filter [%d] nested %d deep, one past the limit: got error %v, want one that says %q", tag, maxFilterDepth+1, err, want)
		}
	}
}
