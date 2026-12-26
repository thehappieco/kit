package jose

import (
	"crypto/ecdsa"
	"slices"
)

// KeySet is a parsed JSON Web Key Set: an issuer's public signing keys by
// kid. A relying party keeps one and passes its Lookup to Verify, so it
// never handles a key, nor names a key type, itself. The zero value and a
// nil *KeySet hold no key.
type KeySet struct {
	keys map[string]*ecdsa.PublicKey
}

// ParseKeySet parses a JSON Web Key Set with exactly the rules of
// ParseJWKS: the whole set is refused, with ErrKeySet, unless every key is a
// public ES256 signing key named by its thumbprint.
func ParseKeySet(data []byte) (*KeySet, error) {
	keys, err := ParseJWKS(data)
	if err != nil {
		return nil, err
	}
	return &KeySet{keys: keys}, nil
}

// Lookup returns the key the set names kid, and whether there is one. It has
// the shape Verify asks for: jose.Verify(token, typ, set.Lookup, &claims).
func (s *KeySet) Lookup(kid string) (*ecdsa.PublicKey, bool) {
	if s == nil {
		return nil, false
	}
	pub, ok := s.keys[kid]
	return pub, ok
}

// Kids lists the kids of the set, sorted.
func (s *KeySet) Kids() []string {
	if s == nil {
		return nil
	}
	kids := make([]string, 0, len(s.keys))
	for kid := range s.keys {
		kids = append(kids, kid)
	}
	slices.Sort(kids)
	return kids
}
