package message

import "fmt"

func (authentication SaslCredentials) Mechanism() LDAPString {
	return authentication.mechanism
}

// Credentials returns the credentials field, or nil if the request's SASL
// authentication carries none (e.g. the first leg of a mechanism that
// expects the server to issue the first challenge). There was previously no
// accessor for this: it was only ever reachable via readComponents, the
// decode path a server handling an incoming BindRequest has no other way
// to drive.
func (authentication SaslCredentials) Credentials() []byte {
	if authentication.credentials == nil {
		return nil
	}
	return []byte(*authentication.credentials)
}

//	SaslCredentials ::= SEQUENCE {
//	     mechanism               LDAPString,
//	     credentials             OCTET STRING OPTIONAL }
func readSaslCredentials(bytes *Bytes) (authentication SaslCredentials, err error) {
	authentication = SaslCredentials{}
	err = bytes.ReadSubBytes(classContextSpecific, TagAuthenticationChoiceSaslCredentials, authentication.readComponents)
	if err != nil {
		err = LdapError{fmt.Sprintf("readSaslCredentials:\n%s", err.Error())}
		return
	}
	return
}
func (authentication *SaslCredentials) readComponents(bytes *Bytes) (err error) {
	authentication.mechanism, err = readLDAPString(bytes)
	if err != nil {
		err = LdapError{fmt.Sprintf("readComponents:\n%s", err.Error())}
		return
	}
	if bytes.HasMoreData() {
		var credentials OCTETSTRING
		credentials, err = readOCTETSTRING(bytes)
		if err != nil {
			err = LdapError{fmt.Sprintf("readComponents:\n%s", err.Error())}
			return
		}
		authentication.credentials = credentials.Pointer()
	}
	return
}

//	SaslCredentials ::= SEQUENCE {
//	     mechanism               LDAPString,
//	     credentials             OCTET STRING OPTIONAL }
func (s SaslCredentials) writeTagged(bytes *Bytes, class int, tag int) (size int) {
	if s.credentials != nil {
		size += s.credentials.write(bytes)
	}
	size += s.mechanism.write(bytes)
	size += bytes.WriteTagAndLength(class, isCompound, tag, size)
	return
}

//	SaslCredentials ::= SEQUENCE {
//	     mechanism               LDAPString,
//	     credentials             OCTET STRING OPTIONAL }
func (s SaslCredentials) sizeTagged(tag int) (size int) {
	if s.credentials != nil {
		size += s.credentials.size()
	}
	size += s.mechanism.size()
	size += sizeTagAndLength(tag, size)
	return
}
