package remote

import (
	"strconv"

	"github.com/brig-sh/brig/internal/secret/internal/keyring"
)

// The provenance format is two short strings rather than the base64 document
// the keychain backends keep in one attribute. A provider keeps metadata as
// labels, tags or annotations, each with a length cap and a narrow alphabet,
// and the document, a JSON object in base64, would be longer than a tag
// value takes and opaque in the provider's console. From is already made of
// letters, digits and a few punctuation bytes, at most 256 of them (see
// keyring.SafeFrom), and an expiry is a decimal number, so both travel as
// they are.
//
// The schema version is not stored: this format is version 1, and a later
// one would be a change to this file. A provenance with neither a source nor
// an expiry carries nothing, so it is written as absent and reads back as
// absent.

// metaOf renders p for a driver. The zero value renders as the zero Meta.
func metaOf(p keyring.Provenance) Meta {
	var m Meta
	if p.From != "" {
		// SafeFrom keeps the round trip total: provenanceOf drops a From it
		// would not print, and a dropped From reads as "brig did not write
		// this", which makes the next import demand -y for good.
		m.From = keyring.SafeFrom(p.From)
	}
	if p.ExpiresAt > 0 {
		m.ExpiresAt = strconv.FormatInt(p.ExpiresAt, 10)
	}
	return m
}

// provenanceOf reads a driver's Meta back into a provenance.
//
// The metadata is not Brig's private space: anyone who can write the
// provider's secrets can set it, and From is printed by `brig secret ls` and
// in a warning that tells the user to run a command. So, as
// keyring.DecodeProvenance does, a From that SafeFrom would change is dropped
// rather than trusted, and an expiry that is not a positive decimal number is
// dropped too. Whatever is dropped reads as absent, which every caller
// already renders.
func provenanceOf(m Meta) keyring.Provenance {
	var p keyring.Provenance
	if m.From != "" && keyring.SafeFrom(m.From) == m.From {
		p.From = m.From
	}
	if n, ok := parseExpiry(m.ExpiresAt); ok {
		p.ExpiresAt = n
	}
	if p.From == "" && p.ExpiresAt == 0 {
		return keyring.Provenance{}
	}
	p.V = keyring.ProvenanceVersion
	return p
}

// parseExpiry reads a positive number of epoch milliseconds in plain decimal
// digits. strconv.ParseInt alone would take a sign.
func parseExpiry(s string) (int64, bool) {
	if s == "" || len(s) > 19 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}
