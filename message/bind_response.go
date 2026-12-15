package message

import "fmt"

//        BindResponse ::= [APPLICATION 1] SEQUENCE {
//             COMPONENTS OF LDAPResult,
//             serverSaslCreds    [7] OCTET STRING OPTIONAL }

func readBindResponse(bytes *Bytes) (bindresponse BindResponse, err error) {
	err = bytes.ReadSubBytes(classApplication, TagBindResponse, bindresponse.readComponents)
	if err != nil {
		err = LdapError{fmt.Sprintf("readBindResponse:\n%s", err.Error())}
		return
	}
	return
}

func (response *BindResponse) readComponents(bytes *Bytes) (err error) {
	err = response.LDAPResult.readComponents(bytes)
	if err != nil {
		err = LdapError{fmt.Sprintf("readComponents:\n%s", err.Error())}
		return
	}
	if bytes.HasMoreData() {
		var tag TagAndLength
		tag, err = bytes.PreviewTagAndLength()
		if err != nil {
			err = LdapError{fmt.Sprintf("readComponents:\n%s", err.Error())}
			return
		}
		if tag.Tag == TagBindResponseServerSaslCreds {
			var serverSaslCreds OCTETSTRING
			serverSaslCreds, err = readTaggedOCTETSTRING(bytes, classContextSpecific, TagBindResponseServerSaslCreds)
			if err != nil {
				err = LdapError{fmt.Sprintf("readComponents:\n%s", err.Error())}
				return
			}
			response.serverSaslCreds = serverSaslCreds.Pointer()
		}
	}
	return
}

func (response BindResponse) write(bytes *Bytes) (size int) {
	if response.serverSaslCreds != nil {
		size += response.serverSaslCreds.writeTagged(bytes, classContextSpecific, TagBindResponseServerSaslCreds)
	}
	size += response.LDAPResult.writeComponents(bytes)
	size += bytes.WriteTagAndLength(classApplication, isCompound, TagBindResponse, size)
	return
}

func (response BindResponse) size() (size int) {
	if response.serverSaslCreds != nil {
		size += response.serverSaslCreds.sizeTagged(TagBindResponseServerSaslCreds)
	}
	size += response.LDAPResult.sizeComponents()
	size += sizeTagAndLength(TagBindResponse, size)
	return
}

// SetServerSaslCredentials sets the serverSaslCreds field a SASL bind
// response carries back to the client -- e.g. a GSSAPI acceptor's AP-REP,
// required for the client to complete mutual authentication, or an
// intermediate mechanism challenge on a saslBindInProgress response.
// There was previously no way to set this field: it was only ever
// populated by readComponents, when parsing a response already received
// off the wire (a decode-only path, i.e. usable only by an LDAP client
// reading a server's reply -- not by code acting as the server itself).
func (response *BindResponse) SetServerSaslCredentials(creds []byte) {
	v := OCTETSTRING(creds)
	response.serverSaslCreds = &v
}

// ServerSaslCredentials returns the serverSaslCreds field, or nil if the
// response doesn't carry one (a simple/anonymous bind's response, or a
// SASL response no mechanism data accompanies).
func (response *BindResponse) ServerSaslCredentials() []byte {
	if response.serverSaslCreds == nil {
		return nil
	}
	return []byte(*response.serverSaslCreds)
}
