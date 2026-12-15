package message

// Randomized whole-message round-trip tests. Every generated LDAPMessage must
// be written as the same bytes that refMessage gives, an independent encoder
// written from the RFC 4511 ASN.1 on top of encoding/asn1, and must be read
// back as a message that is written as those bytes again.
//
// The seed is fixed, so a failure reproduces.

import (
	"bytes"
	"encoding/asn1"
	"fmt"
	"math"
	"math/rand"
	"reflect"
	"sort"
	"testing"
)

const roundTripSeed = 20261214

// ---------------------------------------------------------------------------
// Reference encoder: RFC 4511 on top of encoding/asn1, sharing no code with
// the library under test.
// ---------------------------------------------------------------------------

func refTLV(class, tag int, compound bool, content ...[]byte) []byte {
	out, err := asn1.Marshal(asn1.RawValue{
		Class:      class,
		Tag:        tag,
		IsCompound: compound,
		Bytes:      bytes.Join(content, nil),
	})
	if err != nil {
		panic(fmt.Sprintf("refTLV: %v", err))
	}
	return out
}

func refSeq(content ...[]byte) []byte { return refTLV(asn1.ClassUniversal, 16, true, content...) }
func refSet(content ...[]byte) []byte { return refTLV(asn1.ClassUniversal, 17, true, content...) }

// refIntTagged encodes an INTEGER or ENUMERATED value under the given tag.
// The contents octets come from encoding/asn1.
func refIntTagged(class, tag int, v int64) []byte {
	enc, err := asn1.Marshal(v)
	if err != nil {
		panic(fmt.Sprintf("refIntTagged: %v", err))
	}
	return refTLV(class, tag, false, enc[2:]) // an int64 never needs a long-form length
}
func refInt(v int64) []byte  { return refIntTagged(asn1.ClassUniversal, 2, v) }
func refEnum(v int64) []byte { return refIntTagged(asn1.ClassUniversal, 10, v) }

func refBoolTagged(class, tag int, b bool) []byte {
	enc, err := asn1.Marshal(b)
	if err != nil {
		panic(fmt.Sprintf("refBoolTagged: %v", err))
	}
	return refTLV(class, tag, false, enc[2:])
}
func refBool(b bool) []byte { return refBoolTagged(asn1.ClassUniversal, 1, b) }

func refOctetsTagged(class, tag int, s string) []byte { return refTLV(class, tag, false, []byte(s)) }
func refOctets(s string) []byte                       { return refOctetsTagged(asn1.ClassUniversal, 4, s) }

const (
	refApp = asn1.ClassApplication
	refCtx = asn1.ClassContextSpecific
)

func refMessage(m LDAPMessage) []byte {
	parts := [][]byte{refInt(int64(m.messageID)), refOp(m.protocolOp)}
	if m.controls != nil {
		var cs [][]byte
		for _, c := range *m.controls {
			cs = append(cs, refControl(c))
		}
		parts = append(parts, refTLV(refCtx, 0, true, cs...))
	}
	return refSeq(parts...)
}

//	Control ::= SEQUENCE {
//	     controlType             LDAPOID,
//	     criticality             BOOLEAN DEFAULT FALSE,
//	     controlValue            OCTET STRING OPTIONAL }
func refControl(c Control) []byte {
	parts := [][]byte{refOctets(string(c.controlType))}
	if c.criticality {
		parts = append(parts, refBool(true))
	}
	if c.controlValue != nil {
		parts = append(parts, refOctets(string(*c.controlValue)))
	}
	return refSeq(parts...)
}

//	LDAPResult ::= SEQUENCE {
//	     resultCode         ENUMERATED { ... },
//	     matchedDN          LDAPDN,
//	     diagnosticMessage  LDAPString,
//	     referral           [3] Referral OPTIONAL }
func refResultComponents(r LDAPResult) [][]byte {
	parts := [][]byte{
		refEnum(int64(r.resultCode)),
		refOctets(string(r.matchedDN)),
		refOctets(string(r.diagnosticMessage)),
	}
	if r.referral != nil {
		var uris [][]byte
		for _, u := range *r.referral {
			uris = append(uris, refOctets(string(u)))
		}
		parts = append(parts, refTLV(refCtx, 3, true, uris...))
	}
	return parts
}

//	PartialAttribute ::= SEQUENCE {
//	     type       AttributeDescription,
//	     vals       SET OF value AttributeValue }
func refPartialAttribute(p PartialAttribute) []byte {
	var vals [][]byte
	for _, v := range p.vals {
		vals = append(vals, refOctets(string(v)))
	}
	return refSeq(refOctets(string(p.type_)), refSet(vals...))
}

func refAVAComponents(a AttributeValueAssertion) [][]byte {
	return [][]byte{refOctets(string(a.attributeDesc)), refOctets(string(a.assertionValue))}
}

func refFilter(f Filter) []byte {
	switch f := f.(type) {
	case FilterAnd:
		var parts [][]byte
		for _, sub := range f {
			parts = append(parts, refFilter(sub))
		}
		return refTLV(refCtx, 0, true, parts...)
	case FilterOr:
		var parts [][]byte
		for _, sub := range f {
			parts = append(parts, refFilter(sub))
		}
		return refTLV(refCtx, 1, true, parts...)
	case FilterNot:
		// Filter is a CHOICE, so [2] is an explicit tag around it.
		return refTLV(refCtx, 2, true, refFilter(f.Filter))
	case FilterEqualityMatch:
		return refTLV(refCtx, 3, true, refAVAComponents(AttributeValueAssertion(f))...)
	case FilterSubstrings:
		var subs [][]byte
		for _, s := range f.substrings {
			switch s := s.(type) {
			case SubstringInitial:
				subs = append(subs, refOctetsTagged(refCtx, 0, string(s)))
			case SubstringAny:
				subs = append(subs, refOctetsTagged(refCtx, 1, string(s)))
			case SubstringFinal:
				subs = append(subs, refOctetsTagged(refCtx, 2, string(s)))
			default:
				panic(fmt.Sprintf("refFilter: unknown substring %T", s))
			}
		}
		return refTLV(refCtx, 4, true, refOctets(string(f.type_)), refSeq(subs...))
	case FilterGreaterOrEqual:
		return refTLV(refCtx, 5, true, refAVAComponents(AttributeValueAssertion(f))...)
	case FilterLessOrEqual:
		return refTLV(refCtx, 6, true, refAVAComponents(AttributeValueAssertion(f))...)
	case FilterPresent:
		return refOctetsTagged(refCtx, 7, string(f))
	case FilterApproxMatch:
		return refTLV(refCtx, 8, true, refAVAComponents(AttributeValueAssertion(f))...)
	case FilterExtensibleMatch:
		//	MatchingRuleAssertion ::= SEQUENCE {
		//	     matchingRule    [1] MatchingRuleId OPTIONAL,
		//	     type            [2] AttributeDescription OPTIONAL,
		//	     matchValue      [3] AssertionValue,
		//	     dnAttributes    [4] BOOLEAN DEFAULT FALSE }
		var parts [][]byte
		if f.matchingRule != nil {
			parts = append(parts, refOctetsTagged(refCtx, 1, string(*f.matchingRule)))
		}
		if f.type_ != nil {
			parts = append(parts, refOctetsTagged(refCtx, 2, string(*f.type_)))
		}
		parts = append(parts, refOctetsTagged(refCtx, 3, string(f.matchValue)))
		if f.dnAttributes {
			parts = append(parts, refBoolTagged(refCtx, 4, true))
		}
		return refTLV(refCtx, 9, true, parts...)
	}
	panic(fmt.Sprintf("refFilter: unknown filter %T", f))
}

func refOp(op ProtocolOp) []byte {
	switch op := op.(type) {
	case BindRequest:
		var auth []byte
		switch a := op.authentication.(type) {
		case OCTETSTRING:
			auth = refOctetsTagged(refCtx, 0, string(a))
		case SaslCredentials:
			parts := [][]byte{refOctets(string(a.mechanism))}
			if a.credentials != nil {
				parts = append(parts, refOctets(string(*a.credentials)))
			}
			auth = refTLV(refCtx, 3, true, parts...)
		default:
			panic(fmt.Sprintf("refOp: unknown authentication %T", a))
		}
		return refTLV(refApp, 0, true, refInt(int64(op.version)), refOctets(string(op.name)), auth)
	case BindResponse:
		parts := refResultComponents(op.LDAPResult)
		if op.serverSaslCreds != nil {
			parts = append(parts, refOctetsTagged(refCtx, 7, string(*op.serverSaslCreds)))
		}
		return refTLV(refApp, 1, true, parts...)
	case UnbindRequest:
		return refTLV(refApp, 2, false)
	case SearchRequest:
		var attrs [][]byte
		for _, a := range op.attributes {
			attrs = append(attrs, refOctets(string(a)))
		}
		return refTLV(refApp, 3, true,
			refOctets(string(op.baseObject)),
			refEnum(int64(op.scope)),
			refEnum(int64(op.derefAliases)),
			refInt(int64(op.sizeLimit)),
			refInt(int64(op.timeLimit)),
			refBool(bool(op.typesOnly)),
			refFilter(op.filter),
			refSeq(attrs...))
	case SearchResultEntry:
		var attrs [][]byte
		for _, a := range op.attributes {
			attrs = append(attrs, refPartialAttribute(a))
		}
		return refTLV(refApp, 4, true, refOctets(string(op.objectName)), refSeq(attrs...))
	case SearchResultDone:
		return refTLV(refApp, 5, true, refResultComponents(LDAPResult(op))...)
	case ModifyRequest:
		var changes [][]byte
		for _, c := range op.changes {
			changes = append(changes, refSeq(refEnum(int64(c.operation)), refPartialAttribute(c.modification)))
		}
		return refTLV(refApp, 6, true, refOctets(string(op.object)), refSeq(changes...))
	case ModifyResponse:
		return refTLV(refApp, 7, true, refResultComponents(LDAPResult(op))...)
	case AddRequest:
		var attrs [][]byte
		for _, a := range op.attributes {
			attrs = append(attrs, refPartialAttribute(PartialAttribute(a)))
		}
		return refTLV(refApp, 8, true, refOctets(string(op.entry)), refSeq(attrs...))
	case AddResponse:
		return refTLV(refApp, 9, true, refResultComponents(LDAPResult(op))...)
	case DelRequest:
		return refOctetsTagged(refApp, 10, string(op))
	case DelResponse:
		return refTLV(refApp, 11, true, refResultComponents(LDAPResult(op))...)
	case ModifyDNRequest:
		parts := [][]byte{
			refOctets(string(op.entry)),
			refOctets(string(op.newrdn)),
			refBool(bool(op.deleteoldrdn)),
		}
		if op.newSuperior != nil {
			parts = append(parts, refOctetsTagged(refCtx, 0, string(*op.newSuperior)))
		}
		return refTLV(refApp, 12, true, parts...)
	case ModifyDNResponse:
		return refTLV(refApp, 13, true, refResultComponents(LDAPResult(op))...)
	case CompareRequest:
		return refTLV(refApp, 14, true, refOctets(string(op.entry)), refSeq(refAVAComponents(op.ava)...))
	case CompareResponse:
		return refTLV(refApp, 15, true, refResultComponents(LDAPResult(op))...)
	case AbandonRequest:
		return refIntTagged(refApp, 16, int64(op))
	case SearchResultReference:
		var uris [][]byte
		for _, u := range op {
			uris = append(uris, refOctets(string(u)))
		}
		return refTLV(refApp, 19, true, uris...)
	case ExtendedRequest:
		parts := [][]byte{refOctetsTagged(refCtx, 0, string(op.requestName))}
		if op.requestValue != nil {
			parts = append(parts, refOctetsTagged(refCtx, 1, string(*op.requestValue)))
		}
		return refTLV(refApp, 23, true, parts...)
	case ExtendedResponse:
		parts := refResultComponents(op.LDAPResult)
		if op.responseName != nil {
			parts = append(parts, refOctetsTagged(refCtx, 10, string(*op.responseName)))
		}
		if op.responseValue != nil {
			parts = append(parts, refOctetsTagged(refCtx, 11, string(*op.responseValue)))
		}
		return refTLV(refApp, 24, true, parts...)
	case IntermediateResponse:
		var parts [][]byte
		if op.responseName != nil {
			parts = append(parts, refOctetsTagged(refCtx, 0, string(*op.responseName)))
		}
		if op.responseValue != nil {
			parts = append(parts, refOctetsTagged(refCtx, 1, string(*op.responseValue)))
		}
		return refTLV(refApp, 25, true, parts...)
	}
	panic(fmt.Sprintf("refOp: unknown protocolOp %T", op))
}

// ---------------------------------------------------------------------------
// Generator
// ---------------------------------------------------------------------------

// boundaryInts sit on each side of every INTEGER contents-length boundary.
var boundaryInts = []int32{
	0, 1, 2, 126, 127, 128, 129, 254, 255, 256, 257,
	32767, 32768, 32769, 65535, 65536, 65537,
	1<<23 - 1, 1 << 23, 1<<23 + 1, 1<<24 - 1, 1 << 24, 1<<24 + 1,
	math.MaxInt32 - 1, math.MaxInt32,
}

// boundaryLens sit on each side of the short/long-form length boundaries.
var boundaryLens = []int{0, 0, 0, 1, 1, 2, 5, 17, 120, 125, 126, 127, 128, 129, 130, 254, 255, 256, 257}

type msgGen struct{ *rand.Rand }

func (g *msgGen) posInt() int32 {
	if g.Intn(4) == 0 {
		return g.Int31()
	}
	return boundaryInts[g.Intn(len(boundaryInts))]
}

func (g *msgGen) str() string {
	b := make([]byte, boundaryLens[g.Intn(len(boundaryLens))])
	g.Read(b) // Arbitrary bytes, not only UTF-8
	return string(b)
}

func (g *msgGen) optOctets() *OCTETSTRING {
	if g.Intn(3) == 0 {
		return nil
	}
	v := OCTETSTRING(g.str())
	return &v
}

func (g *msgGen) optOID() *LDAPOID {
	if g.Intn(3) == 0 {
		return nil
	}
	v := LDAPOID(g.str())
	return &v
}

// count returns a list length: usually small, sometimes wide.
func (g *msgGen) count(min int) int {
	switch g.Intn(10) {
	case 0:
		return min
	case 1:
		return min + 20 + g.Intn(40)
	}
	return min + g.Intn(4)
}

var resultCodes = func() (codes []ENUMERATED) {
	for c := range EnumeratedLDAPResultCode {
		codes = append(codes, c)
	}
	// Map order is random; sort so the seed fully determines the output.
	sort.Slice(codes, func(i, j int) bool { return codes[i] < codes[j] })
	return
}()

func (g *msgGen) result() LDAPResult {
	r := LDAPResult{
		resultCode:        resultCodes[g.Intn(len(resultCodes))],
		matchedDN:         LDAPDN(g.str()),
		diagnosticMessage: LDAPString(g.str()),
	}
	if g.Intn(3) == 0 {
		ref := Referral{}
		for n := g.count(1); n > 0; n-- { // SIZE (1..MAX)
			ref = append(ref, URI(g.str()))
		}
		r.referral = &ref
	}
	return r
}

func (g *msgGen) partialAttribute(minVals int) PartialAttribute {
	p := PartialAttribute{type_: AttributeDescription(g.str())}
	for n := g.count(minVals); n > 0; n-- {
		p.vals = append(p.vals, AttributeValue(g.str()))
	}
	return p
}

func (g *msgGen) ava() AttributeValueAssertion {
	return AttributeValueAssertion{
		attributeDesc:  AttributeDescription(g.str()),
		assertionValue: AssertionValue(g.str()),
	}
}

func (g *msgGen) filter(depth int) Filter {
	k := g.Intn(10)
	if depth <= 0 && k < 3 {
		k = 3 + g.Intn(7)
	}
	switch k {
	case 0:
		f := FilterAnd{}
		for n := g.count(1); n > 0; n-- {
			f = append(f, g.filter(depth-1))
		}
		return f
	case 1:
		f := FilterOr{}
		for n := g.count(1); n > 0; n-- {
			f = append(f, g.filter(depth-1))
		}
		return f
	case 2:
		return FilterNot{g.filter(depth - 1)}
	case 3:
		return FilterEqualityMatch(g.ava())
	case 4:
		// The reader allows at most one initial and one final; every
		// combination of initial / any* / final is generated.
		f := FilterSubstrings{type_: AttributeDescription(g.str())}
		if g.Intn(2) == 0 {
			f.substrings = append(f.substrings, SubstringInitial(g.str()))
		}
		for n := g.Intn(4); n > 0; n-- {
			f.substrings = append(f.substrings, SubstringAny(g.str()))
		}
		if g.Intn(2) == 0 || len(f.substrings) == 0 {
			f.substrings = append(f.substrings, SubstringFinal(g.str()))
		}
		return f
	case 5:
		return FilterGreaterOrEqual(g.ava())
	case 6:
		return FilterLessOrEqual(g.ava())
	case 7:
		return FilterPresent(g.str())
	case 8:
		return FilterApproxMatch(g.ava())
	default:
		f := FilterExtensibleMatch{
			matchValue:   AssertionValue(g.str()),
			dnAttributes: BOOLEAN(g.Intn(2) == 0),
		}
		if g.Intn(2) == 0 {
			v := MatchingRuleId(g.str())
			f.matchingRule = &v
		}
		if g.Intn(2) == 0 {
			v := AttributeDescription(g.str())
			f.type_ = &v
		}
		return f
	}
}

const numProtocolOps = 21

func (g *msgGen) op(kind int) ProtocolOp {
	switch kind {
	case 0:
		r := BindRequest{version: INTEGER(1 + g.Intn(127)), name: LDAPDN(g.str())}
		if g.Intn(2) == 0 {
			r.authentication = OCTETSTRING(g.str())
		} else {
			r.authentication = SaslCredentials{mechanism: LDAPString(g.str()), credentials: g.optOctets()}
		}
		return r
	case 1:
		return BindResponse{LDAPResult: g.result(), serverSaslCreds: g.optOctets()}
	case 2:
		return UnbindRequest{}
	case 3:
		r := SearchRequest{
			baseObject:   LDAPDN(g.str()),
			scope:        ENUMERATED(g.Intn(3)),
			derefAliases: ENUMERATED(g.Intn(4)),
			sizeLimit:    INTEGER(g.posInt()),
			timeLimit:    INTEGER(g.posInt()),
			typesOnly:    BOOLEAN(g.Intn(2) == 0),
			filter:       g.filter(1 + g.Intn(5)),
		}
		for n := g.count(0); n > 0; n-- {
			r.attributes = append(r.attributes, LDAPString(g.str()))
		}
		return r
	case 4:
		r := SearchResultEntry{objectName: LDAPDN(g.str())}
		for n := g.count(0); n > 0; n-- {
			r.attributes = append(r.attributes, g.partialAttribute(0))
		}
		return r
	case 5:
		return SearchResultDone(g.result())
	case 6:
		r := ModifyRequest{object: LDAPDN(g.str())}
		for n := g.count(0); n > 0; n-- {
			r.changes = append(r.changes, ModifyRequestChange{
				operation:    ENUMERATED(g.Intn(3)),
				modification: g.partialAttribute(0),
			})
		}
		return r
	case 7:
		return ModifyResponse(g.result())
	case 8:
		r := AddRequest{entry: LDAPDN(g.str())}
		for n := g.count(0); n > 0; n-- {
			r.attributes = append(r.attributes, Attribute(g.partialAttribute(1))) // vals SIZE (1..MAX)
		}
		return r
	case 9:
		return AddResponse(g.result())
	case 10:
		return DelRequest(g.str())
	case 11:
		return DelResponse(g.result())
	case 12:
		r := ModifyDNRequest{
			entry:        LDAPDN(g.str()),
			newrdn:       RelativeLDAPDN(g.str()),
			deleteoldrdn: BOOLEAN(g.Intn(2) == 0),
		}
		if g.Intn(2) == 0 {
			v := LDAPDN(g.str())
			r.newSuperior = &v
		}
		return r
	case 13:
		return ModifyDNResponse(g.result())
	case 14:
		return CompareRequest{entry: LDAPDN(g.str()), ava: g.ava()}
	case 15:
		return CompareResponse(g.result())
	case 16:
		return AbandonRequest(g.posInt())
	case 17:
		r := SearchResultReference{}
		for n := g.count(1); n > 0; n-- {
			r = append(r, URI(g.str()))
		}
		return r
	case 18:
		return ExtendedRequest{requestName: LDAPOID(g.str()), requestValue: g.optOctets()}
	case 19:
		return ExtendedResponse{LDAPResult: g.result(), responseName: g.optOID(), responseValue: g.optOctets()}
	case 20:
		return IntermediateResponse{responseName: g.optOID(), responseValue: g.optOctets()}
	}
	panic("msgGen.op: bad kind")
}

func (g *msgGen) message(kind int) LDAPMessage {
	m := LDAPMessage{messageID: MessageID(g.posInt()), protocolOp: g.op(kind)}
	if g.Intn(3) == 0 {
		cs := Controls{}
		for n := g.count(0); n > 0; n-- {
			cs = append(cs, Control{
				controlType:  LDAPOID(g.str()),
				criticality:  BOOLEAN(g.Intn(2) == 0),
				controlValue: g.optOctets(),
			})
		}
		m.controls = &cs
	}
	return m
}

// ---------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------

// checkRoundTrip returns an error unless m is written as the bytes the
// reference encoder gives, and those bytes are read back as a message that is
// written the same way. Write fails if size() and write() disagree.
func checkRoundTrip(m LDAPMessage) error {
	out, err := m.Write()
	if err != nil {
		return fmt.Errorf("Write: %v", err)
	}
	got := out.Bytes()
	if want := refMessage(m); !bytes.Equal(got, want) {
		return fmt.Errorf("Write differs from the reference encoder at byte %d:\n got % x\nwant % x",
			firstDiff(got, want), clip(got), clip(want))
	}
	rd := NewBytes(0, got)
	back, err := ReadLDAPMessage(rd)
	if err != nil {
		return fmt.Errorf("ReadLDAPMessage(% x): %v", clip(got), err)
	}
	if rd.offset != len(got) {
		return fmt.Errorf("ReadLDAPMessage consumed %d of %d bytes", rd.offset, len(got))
	}
	again, err := back.Write()
	if err != nil {
		return fmt.Errorf("Write after Read: %v", err)
	}
	if !bytes.Equal(again.Bytes(), got) {
		return fmt.Errorf("Write(Read(b)) differs from b at byte %d:\n got % x\nwant % x",
			firstDiff(again.Bytes(), got), clip(again.Bytes()), clip(got))
	}
	return nil
}

func clip(b []byte) []byte {
	if len(b) > 64 {
		return b[:64]
	}
	return b
}

func firstDiff(a, b []byte) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			return i
		}
	}
	if len(a) < len(b) {
		return len(a)
	}
	return len(b)
}

func opName(m LDAPMessage) string { return reflect.TypeOf(m.protocolOp).Name() }

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

func TestRandomMessagesRoundTrip(t *testing.T) {
	g := &msgGen{rand.New(rand.NewSource(roundTripSeed))}
	for i, failures := 0, 0; i < 250*numProtocolOps && failures < 10; i++ {
		m := g.message(i % numProtocolOps)
		if err := checkRoundTrip(m); err != nil {
			failures++
			t.Errorf("message %d, %s, message ID %d: %v", i, opName(m), m.messageID, err)
		}
	}
}

// TestCorpusAgainstReferenceEncoder holds the hand-written vectors in
// read_test.go to the same reference encoder. It checks the reference encoder
// as much as the library: the two were written separately.
func TestCorpusAgainstReferenceEncoder(t *testing.T) {
	for i, test := range getLDAPMessageTestData() {
		if want := refMessage(test.out); !bytes.Equal(test.bytes.bytes, want) {
			t.Errorf("#%d (%s): corpus bytes differ from the reference encoder at byte %d", i, opName(test.out), firstDiff(test.bytes.bytes, want))
		}
		if err := checkRoundTrip(test.out); err != nil {
			t.Errorf("#%d (%s): %v", i, opName(test.out), err)
		}
	}
}

// TestEveryIntegerFieldAtEveryBoundary puts each boundary value in each
// INTEGER and ENUMERATED field of the protocol.
func TestEveryIntegerFieldAtEveryBoundary(t *testing.T) {
	for _, v := range boundaryInts {
		msgs := []LDAPMessage{
			{messageID: MessageID(v), protocolOp: UnbindRequest{}},
			{messageID: 1, protocolOp: AbandonRequest(v)},
			{messageID: 1, protocolOp: SearchRequest{sizeLimit: INTEGER(v), filter: FilterPresent("objectClass")}},
			{messageID: 1, protocolOp: SearchRequest{timeLimit: INTEGER(v), filter: FilterPresent("objectClass")}},
		}
		if v >= 1 && v <= 127 {
			msgs = append(msgs, LDAPMessage{messageID: 1, protocolOp: BindRequest{version: INTEGER(v), authentication: OCTETSTRING("")}})
		}
		for _, m := range msgs {
			if err := checkRoundTrip(m); err != nil {
				t.Errorf("%s with %d: %v", opName(m), v, err)
			}
		}
	}
	for _, code := range resultCodes {
		for _, m := range []LDAPMessage{
			{messageID: 1, protocolOp: BindResponse{LDAPResult: LDAPResult{resultCode: code}}},
			{messageID: 1, protocolOp: SearchResultDone{resultCode: code}},
			{messageID: 1, protocolOp: ExtendedResponse{LDAPResult: LDAPResult{resultCode: code}}},
		} {
			if err := checkRoundTrip(m); err != nil {
				t.Errorf("%s with result code %d: %v", opName(m), code, err)
			}
		}
	}
}

// TestEnclosingLengthBoundaries grows one value a byte at a time so that
// each enclosing length (SET, PartialAttribute, attribute list, entry,
// message, and the control around it) crosses 127/128, 255/256 and
// 65535/65536 on its own step.
func TestEnclosingLengthBoundaries(t *testing.T) {
	var lens []int
	for n := 0; n <= 300; n++ {
		lens = append(lens, n)
	}
	for n := 65536 - 80; n <= 65536+10; n++ {
		lens = append(lens, n)
	}
	if !testing.Short() {
		lens = append(lens, 1<<24-40, 1<<24-1)
	}
	for _, n := range lens {
		val := string(make([]byte, n))
		ctl := Controls{{controlType: "1.2.3", controlValue: OCTETSTRING(val).Pointer()}}
		creds := OCTETSTRING(val)
		filter := Filter(FilterEqualityMatch{attributeDesc: "cn", assertionValue: AssertionValue(val)})
		for d := 0; d < 6; d++ {
			filter = FilterAnd{FilterNot{filter}}
		}
		for _, m := range []LDAPMessage{
			{messageID: 1, protocolOp: SearchResultEntry{objectName: "cn=x", attributes: PartialAttributeList{
				{type_: "cn", vals: []AttributeValue{AttributeValue(val)}},
			}}},
			{messageID: 300, protocolOp: BindResponse{LDAPResult: LDAPResult{resultCode: ResultCodeSaslBindInProgress}, serverSaslCreds: &creds}},
			{messageID: 70000, protocolOp: SearchResultDone{diagnosticMessage: LDAPString(val)}, controls: &ctl},
			{messageID: 1, protocolOp: SearchRequest{filter: filter}},
		} {
			if err := checkRoundTrip(m); err != nil {
				t.Errorf("%s with a %d-byte value: %v", opName(m), n, err)
			}
		}
	}
}

// A tag number of 31 or more is written in base 128, with bit 8 set on every
// octet but the last (X.690 8.1.2.4). LDAP has no such tag, so the tests above
// never write one, and writeBase128Int once set bit 8 on the wrong octets for
// every tag number outside 128 to 16383.
func TestWriteLongFormTagMatchesEncodingASN1(t *testing.T) {
	for _, tag := range []int{31, 127, 128, 16383, 16384, 2097151, 2097152} {
		want := refTLV(asn1.ClassUniversal, tag, false, []byte("x"))
		if got := writePrimitive(tag, OCTETSTRING("x")); !bytes.Equal(got, want) {
			t.Errorf("tag %d: wrote % x, want % x", tag, got, want)
		}
	}
}
