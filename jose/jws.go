package jose

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
)

// headerMembers are the only protected header members a token may have.
var headerMembers = []string{"alg", "kid", "typ"}

// Sign returns a compact JWS of claims, which must marshal to a JSON object,
// with the header {"alg":"ES256","kid":<k.ID>,"typ":<typ>}.
func Sign(k *Key, typ string, claims any) (string, error) {
	if k == nil || k.Private == nil {
		return "", ErrKey
	}
	if id := Thumbprint(&k.Private.PublicKey); id == "" || k.ID != id {
		return "", fmt.Errorf("%w: ID is not the key's thumbprint", ErrKey)
	}
	if !validType(typ) {
		return "", errType
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrClaims, err)
	}
	if len(payload) == 0 || payload[0] != '{' {
		return "", fmt.Errorf("%w: not a JSON object", ErrClaims)
	}
	// k.ID is a thumbprint and typ of the type's alphabet, so neither needs
	// JSON escaping.
	header := `{"alg":"ES256","kid":"` + k.ID + `","typ":"` + typ + `"}`
	input := b64.EncodeToString([]byte(header)) + "." + b64.EncodeToString(payload)
	if len(input)+1+b64.EncodedLen(sigLen) > MaxTokenLen {
		return "", fmt.Errorf("%w: token would exceed %d bytes", ErrClaims, MaxTokenLen)
	}
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, k.Private, digest[:])
	if err != nil {
		return "", fmt.Errorf("jose: sign: %w", err)
	}
	sig := make([]byte, sigLen)
	r.FillBytes(sig[:coordLen])
	s.FillBytes(sig[coordLen:])
	return input + "." + b64.EncodeToString(sig), nil
}

// Verify checks token, of the type typ, and decodes its claims into dst,
// which may be nil to skip decoding. It decodes as encoding/json does, which
// takes a claim given twice, or named in another case: a caller whose claims
// must be exact reads Payload's bytes itself. On error, dst must not be used.
//
// Errors: Payload's, and ErrMalformed for claims that do not decode.
func Verify(token, typ string, keys func(kid string) (*ecdsa.PublicKey, bool), dst any) error {
	payload, err := Payload(token, typ, keys)
	if err != nil || dst == nil {
		return err
	}
	if err := json.Unmarshal(payload, dst); err != nil {
		return fmt.Errorf("%w: claims: %w", ErrMalformed, err)
	}
	return nil
}

// Payload checks token, of the type typ, and returns the JSON object it
// signs, byte for byte. keys returns the public key for a kid; it is called
// only once the token is otherwise well formed.
//
// Errors: ErrMalformed, ErrHeader, ErrUnknownKey or ErrSignature, wrapped.
func Payload(token, typ string, keys func(kid string) (*ecdsa.PublicKey, bool)) ([]byte, error) {
	if len(token) > MaxTokenLen {
		return nil, fmt.Errorf("%w: longer than %d bytes", ErrMalformed, MaxTokenLen)
	}
	if strings.Count(token, ".") != 2 {
		return nil, fmt.Errorf("%w: not three segments", ErrMalformed)
	}
	h, rest, _ := strings.Cut(token, ".")
	p, s, _ := strings.Cut(rest, ".")

	headerJSON, err := decodeSegment(h)
	if err != nil {
		return nil, fmt.Errorf("%w: header: %w", ErrMalformed, err)
	}
	payload, err := decodeSegment(p)
	if err != nil {
		return nil, fmt.Errorf("%w: payload: %w", ErrMalformed, err)
	}
	sig, err := decodeSegment(s)
	if err != nil {
		return nil, fmt.Errorf("%w: signature: %w", ErrMalformed, err)
	}
	kid, err := parseHeader(headerJSON, typ)
	if err != nil {
		return nil, err
	}
	if len(sig) != sigLen {
		return nil, fmt.Errorf("%w: %d bytes, want %d", ErrSignature, len(sig), sigLen)
	}

	pub, ok := keys(kid)
	if !ok || pub == nil || pub.Curve != elliptic.P256() {
		return nil, fmt.Errorf("%w: kid %s", ErrUnknownKey, kid)
	}
	if err := verifySignature(pub, h+"."+p, sig); err != nil {
		return nil, err
	}
	if !isJSONObject(payload) {
		return nil, fmt.Errorf("%w: payload is not a JSON object", ErrMalformed)
	}
	return payload, nil
}

var errType = fmt.Errorf("%w: the type asked for is not 1 to 64 of [A-Za-z0-9+./_-]", ErrHeader)

// validType reports whether typ is a type a token may be asked for.
func validType(typ string) bool {
	if typ == "" || len(typ) > 64 {
		return false
	}
	for i := 0; i < len(typ); i++ {
		if c := typ[i]; !isBase64URLByte(c) && c != '+' && c != '.' && c != '/' {
			return false
		}
	}
	return true
}

// parseHeader returns the kid of a header that is exactly
// {"alg":"ES256","kid":<thumbprint>,"typ":<typ>}, members in any order and
// typ compared exactly.
func parseHeader(raw []byte, typ string) (string, error) {
	if !validType(typ) {
		return "", errType
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	m, err := readStrings(dec, headerMembers)
	if err == nil {
		err = expectEnd(dec)
	}
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrHeader, err)
	}
	switch {
	case m["alg"] != "ES256":
		return "", fmt.Errorf("%w: alg is not ES256", ErrHeader)
	case m["typ"] != typ:
		return "", fmt.Errorf("%w: typ is not %s", ErrHeader, typ)
	case !isThumbprint(m["kid"]):
		return "", fmt.Errorf("%w: kid is not a key thumbprint", ErrHeader)
	}
	return m["kid"], nil
}

// verifySignature checks a raw r||s ES256 signature over the JWS signing
// input. It knows nothing about headers, which is what lets the RFC 7515
// Appendix A.3 example, whose header has no kid or typ, be checked directly.
func verifySignature(pub *ecdsa.PublicKey, signingInput string, sig []byte) error {
	if len(sig) != sigLen {
		return fmt.Errorf("%w: %d bytes, want %d", ErrSignature, len(sig), sigLen)
	}
	n := elliptic.P256().Params().N
	r := new(big.Int).SetBytes(sig[:coordLen])
	s := new(big.Int).SetBytes(sig[coordLen:])
	// Both must be in [1, n-1]. Low S is not required: ES256 never asked
	// for it, and other signers do not produce it.
	if r.Sign() == 0 || s.Sign() == 0 || r.Cmp(n) >= 0 || s.Cmp(n) >= 0 {
		return fmt.Errorf("%w: r or s out of range", ErrSignature)
	}
	digest := sha256.Sum256([]byte(signingInput))
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return ErrSignature
	}
	return nil
}

// isJSONObject reports whether b is valid JSON whose top value is an object.
func isJSONObject(b []byte) bool {
	t := bytes.TrimLeft(b, " \t\r\n")
	return len(t) > 0 && t[0] == '{' && json.Valid(b)
}
