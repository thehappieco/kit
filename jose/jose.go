// Package jose signs and verifies the one kind of JSON Web Signature the
// platform's id. issues: an ES256 compact JWS whose protected header is
// exactly
//
//	{"alg":"ES256","kid":"<RFC 7638 thumbprint>","typ":"<the type>"}
//
// The type is the caller's to name, on both sides, and is what keeps one kind
// of statement under a key from passing for another: id. signs its ID tokens
// with TypeJWT and a ticket's sign-in statement with a type of its own (SPEC
// section 11.25), and a verifier that asks for one refuses the other.
//
// The rule the package enforces is that nothing inside a token decides how
// the token is verified. There is one algorithm and no negotiation. A header
// that names a key by URL or carries one inline (jku, x5u, x5c, jwk),
// declares critical extensions (crit), or has any member besides alg, kid and
// typ is refused before a key is looked up. The verifier is handed its keys
// by the caller, by kid, and that is the only place keys come from.
//
// Every token has one spelling: unpadded base64url with zero trailing bits
// and no line breaks, exactly three segments, at most MaxTokenLen bytes, and a
// signature that is the raw 64-byte r||s of RFC 7518 section 3.4, never DER.
// The one exception is ECDSA itself: (r, s) and (r, n-s) are both valid, so
// callers must identify a token by its jti claim, never by its bytes.
//
// A kid is always the RFC 7638 thumbprint of the key it names. Sign refuses a
// Key whose ID is anything else and ParseJWKS refuses a JWK whose kid is
// anything else, so a kid can never be pointed at different key material.
//
// Payload and Verify check size, structure, header and encoding before they
// ask for a key, so a malformed token can never make a reader fetch the key
// set. They check signatures only; the claims (iss, aud, exp, ...) are the
// caller's job. KeyCache holds an issuer's key set as an app keeps it.
//
// Taken from the platform's internal/jose at commit a1cbfb27, with its tests:
// the type became a parameter, Payload was added, and KeyCache follows the
// key cache of the platform's internal/oidcrp at the same commit. The package
// uses only the standard library, and nothing newer than the Go of the kit's
// go.mod.
package jose

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
)

// TypeJWT is the type of an ID token.
const TypeJWT = "JWT"

// MaxTokenLen is the largest token, in bytes, that Sign produces and Verify
// accepts.
const MaxTokenLen = 8 << 10

const (
	// coordLen is the size of a P-256 coordinate and of each half of r||s.
	coordLen = 32
	// sigLen is the raw r||s signature size (RFC 7518 section 3.4).
	sigLen = 2 * coordLen
	// thumbprintLen is a SHA-256 digest in unpadded base64url.
	thumbprintLen = 43
)

var (
	// ErrMalformed means the token is not a canonical three-segment compact
	// JWS of acceptable size, or its payload is not a JSON object that
	// decodes into the destination.
	ErrMalformed = errors.New("jose: malformed token")
	// ErrHeader means the protected header is not exactly
	// {"alg":"ES256","kid":<thumbprint>,"typ":<the type asked for>}, or the
	// type asked for is not one: 1 to 64 of [A-Za-z0-9+./_-].
	ErrHeader = errors.New("jose: header refused")
	// ErrUnknownKey means the caller has no usable P-256 key for the kid. A
	// relying party may refetch its JWKS once and try again.
	ErrUnknownKey = errors.New("jose: unknown key")
	// ErrSignature means the signature is not 64 bytes, r or s is out of
	// range, or it does not verify under the key named by kid.
	ErrSignature = errors.New("jose: bad signature")
	// ErrKey means Sign was given a key that is not a P-256 private key whose
	// ID is its own thumbprint.
	ErrKey = errors.New("jose: unusable signing key")
	// ErrClaims means Sign was given claims that do not marshal to a JSON
	// object, or that would make the token longer than MaxTokenLen.
	ErrClaims = errors.New("jose: claims refused")
	// ErrKeySet means ParseJWKS was given something other than a JSON Web
	// Key Set made only of public ES256 signing keys named by thumbprint.
	ErrKeySet = errors.New("jose: key set refused")
)

// b64 is the only encoding a token or a JWK member may use.
var b64 = base64.RawURLEncoding.Strict()

var errNotBase64url = errors.New("not unpadded base64url")

// Key is a signing key. ID must be Thumbprint(&Private.PublicKey).
type Key struct {
	ID      string
	Private *ecdsa.PrivateKey
}

// PublicKey is the verifying half of a Key, as published in the JWKS.
type PublicKey struct {
	ID  string
	Key *ecdsa.PublicKey
}

// GenerateKey creates a new P-256 signing key named by its thumbprint.
func GenerateKey() (*Key, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Key{ID: Thumbprint(&priv.PublicKey), Private: priv}, nil
}

// Public returns the key's public half under the same ID.
func (k *Key) Public() PublicKey {
	return PublicKey{ID: k.ID, Key: &k.Private.PublicKey}
}

// Thumbprint returns the RFC 7638 SHA-256 thumbprint of a P-256 public key in
// unpadded base64url (43 characters). It is the kid of that key. For anything
// that is not a valid P-256 public key it returns "", which matches no kid.
func Thumbprint(pub *ecdsa.PublicKey) string {
	x, y, ok := coordinates(pub)
	if !ok {
		return ""
	}
	// RFC 7638 section 3.2: the required members only, in lexicographic order, with
	// no whitespace. Every value is plain ASCII, so no escaping is involved.
	sum := sha256.Sum256([]byte(`{"crv":"P-256","kty":"EC","x":"` + x + `","y":"` + y + `"}`))
	return b64.EncodeToString(sum[:])
}

// coordinates returns the base64url x and y of a valid P-256 public key.
func coordinates(pub *ecdsa.PublicKey) (x, y string, ok bool) {
	if pub == nil || pub.Curve != elliptic.P256() {
		return "", "", false
	}
	point, err := pub.Bytes() // 0x04 || X || Y, and an error for invalid points
	if err != nil || len(point) != 1+2*coordLen {
		return "", "", false
	}
	return b64.EncodeToString(point[1 : 1+coordLen]), b64.EncodeToString(point[1+coordLen:]), true
}

// isThumbprint reports whether s has the shape of a kid: 43 canonical
// base64url characters encoding 32 bytes.
func isThumbprint(s string) bool {
	if len(s) != thumbprintLen {
		return false
	}
	raw, err := decodeSegment(s)
	return err == nil && len(raw) == sha256.Size
}

// decodeSegment decodes unpadded base64url and refuses every other spelling:
// padding, the standard alphabet, line breaks (which encoding/base64 would
// otherwise skip) and non-zero trailing bits.
func decodeSegment(s string) ([]byte, error) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isBase64URLByte(c) {
			return nil, errNotBase64url
		}
	}
	return b64.DecodeString(s)
}

// isBase64URLByte reports whether c is in the RFC 4648 section 5 alphabet.
func isBase64URLByte(c byte) bool {
	return 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_'
}
