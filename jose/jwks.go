package jose

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"errors"
	"fmt"
)

// maxJWKSLen bounds the document ParseJWKS reads. A set holds a handful of
// keys of about 200 bytes each.
const maxJWKSLen = 64 << 10

// jwkMembers are the members every published JWK has, and the only ones.
var jwkMembers = []string{"kty", "crv", "x", "y", "kid", "use", "alg"}

// JWKS is a JSON Web Key Set (RFC 7517 section 5) as id. publishes it.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// JWK is a public ES256 signing key (RFC 7517, RFC 7518 section 6.2.1).
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
}

// JWK returns the key as published in the JWKS. X and Y are empty if p.Key
// is not a valid P-256 key, which ParseJWKS then refuses.
func (p PublicKey) JWK() JWK {
	x, y, _ := coordinates(p.Key)
	return JWK{Kty: "EC", Crv: "P-256", X: x, Y: y, Kid: p.ID, Use: "sig", Alg: "ES256"}
}

// ParseJWKS returns the keys of a JSON Web Key Set by kid. The whole set is
// refused, with ErrKeySet, unless it is exactly {"keys":[...]} with at least
// one key and every key has exactly the members kty "EC", crv "P-256",
// use "sig", alg "ES256", x and y of a point on the curve, and kid equal to
// that point's thumbprint. A private member ("d") or any other member is
// refused, as is a repeated kid. Refusing the set rather than skipping a key
// keeps a relying party on its last good set instead of a partial one.
func ParseJWKS(data []byte) (map[string]*ecdsa.PublicKey, error) {
	if len(data) > maxJWKSLen {
		return nil, fmt.Errorf("%w: longer than %d bytes", ErrKeySet, maxJWKSLen)
	}
	members, err := readKeySet(data)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeySet, err)
	}
	if len(members) == 0 {
		return nil, fmt.Errorf("%w: no keys", ErrKeySet)
	}
	out := make(map[string]*ecdsa.PublicKey, len(members))
	for i, m := range members {
		pub, err := parseJWK(m)
		if err != nil {
			return nil, fmt.Errorf("%w: key %d: %w", ErrKeySet, i, err)
		}
		if _, dup := out[m["kid"]]; dup {
			return nil, fmt.Errorf("%w: key %d: repeated kid", ErrKeySet, i)
		}
		out[m["kid"]] = pub
	}
	return out, nil
}

// readKeySet returns the members of each key in {"keys":[{...},...]}.
func readKeySet(data []byte) ([]map[string]string, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := expectDelim(dec, '{', errNotObject); err != nil {
		return nil, err
	}
	var keys []map[string]string
	seen := false
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if name, _ := tok.(string); name != "keys" {
			return nil, errNotAllowed
		}
		if seen {
			return nil, errDuplicate
		}
		seen = true
		if err := expectDelim(dec, '[', errNotArray); err != nil {
			return nil, err
		}
		for dec.More() {
			m, err := readStrings(dec, jwkMembers)
			if err != nil {
				return nil, err
			}
			keys = append(keys, m)
		}
		if err := expectDelim(dec, ']', errUnterminated); err != nil {
			return nil, err
		}
	}
	if err := expectDelim(dec, '}', errUnterminated); err != nil {
		return nil, err
	}
	if err := expectEnd(dec); err != nil {
		return nil, err
	}
	return keys, nil
}

// parseJWK turns the members of one JWK into a P-256 public key.
func parseJWK(m map[string]string) (*ecdsa.PublicKey, error) {
	for _, name := range jwkMembers {
		if _, ok := m[name]; !ok {
			return nil, errors.New("missing " + name)
		}
	}
	switch {
	case m["kty"] != "EC":
		return nil, errors.New("kty is not EC")
	case m["crv"] != "P-256":
		return nil, errors.New("crv is not P-256")
	case m["use"] != "sig":
		return nil, errors.New("use is not sig")
	case m["alg"] != "ES256":
		return nil, errors.New("alg is not ES256")
	}
	x, errX := decodeSegment(m["x"])
	y, errY := decodeSegment(m["y"])
	if errX != nil || errY != nil || len(x) != coordLen || len(y) != coordLen {
		return nil, errors.New("x and y are not 32-byte base64url coordinates")
	}
	point := append(append([]byte{4}, x...), y...)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		return nil, errors.New("not a point on P-256")
	}
	if m["kid"] != Thumbprint(pub) {
		return nil, errors.New("kid is not the key's thumbprint")
	}
	return pub, nil
}
