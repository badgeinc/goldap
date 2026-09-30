package message

import "fmt"

//             extensibleMatch [9] MatchingRuleAssertion,
func readFilterExtensibleMatch(bytes *Bytes) (filterextensiblematch FilterExtensibleMatch, err error) {
	var matchingruleassertion MatchingRuleAssertion
	matchingruleassertion, err = readTaggedMatchingRuleAssertion(bytes, classContextSpecific, TagFilterExtensibleMatch)
	if err != nil {
		err = LdapError{fmt.Sprintf("readFilterExtensibleMatch:\n%s", err.Error())}
		return
	}
	filterextensiblematch = FilterExtensibleMatch(matchingruleassertion)
	return
}

//             extensibleMatch [9] MatchingRuleAssertion,
func (f FilterExtensibleMatch) write(bytes *Bytes) int {
	return MatchingRuleAssertion(f).writeTagged(bytes, classContextSpecific, TagFilterExtensibleMatch)
}
func (filterAnd FilterExtensibleMatch) getFilterTag() int {
	return TagFilterExtensibleMatch
}

//             extensibleMatch [9] MatchingRuleAssertion,
func (f FilterExtensibleMatch) size() int {
	return MatchingRuleAssertion(f).sizeTagged(TagFilterExtensibleMatch)
}

// MatchingRule returns the matching rule OID or name, or nil if the filter names none.
func (f *FilterExtensibleMatch) MatchingRule() *MatchingRuleId {
	return f.matchingRule
}

// Type_ returns the attribute the filter matches, or nil if it names none.
func (f *FilterExtensibleMatch) Type_() *AttributeDescription {
	return f.type_
}

// MatchValue returns the value the filter asserts.
func (f *FilterExtensibleMatch) MatchValue() AssertionValue {
	return f.matchValue
}

// DnAttributes reports whether the filter also matches attributes of the entry's DN.
func (f *FilterExtensibleMatch) DnAttributes() BOOLEAN {
	return f.dnAttributes
}
