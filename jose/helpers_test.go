package jose_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/thehappieco/kit/jose"
)

// claims is a cut-down ID token, enough to see claims survive a round trip.
type claims struct {
	Iss string `json:"iss"`
	Sub string `json:"sub"`
	Aud string `json:"aud"`
	Exp int64  `json:"exp"`
}

var enc = base64.RawURLEncoding

func newKey(t testing.TB) *jose.Key {
	t.Helper()
	k, err := jose.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return k
}

// lookup serves the public halves of keys by their IDs, as a relying party
// serves a parsed JWKS.
func lookup(keys ...*jose.Key) func(string) (*ecdsa.PublicKey, bool) {
	return func(kid string) (*ecdsa.PublicKey, bool) {
		for _, k := range keys {
			if k.ID == kid {
				return &k.Private.PublicKey, true
			}
		}
		return nil, false
	}
}

// lookupNever fails the test if Verify asks for a key. A relying party
// refetches its JWKS on an unknown kid, so reaching the lookup is a cost a
// malformed token must not be able to impose.
func lookupNever(t *testing.T) func(string) (*ecdsa.PublicKey, bool) {
	return func(string) (*ecdsa.PublicKey, bool) {
		t.Helper()
		t.Error("the key lookup was reached")
		return nil, false
	}
}

// signRaw signs arbitrary header and payload bytes with a correct ES256
// signature, so a rejection of the result can only be about the header or
// payload, never the signature.
func signRaw(t testing.TB, priv *ecdsa.PrivateKey, header, payload string) string {
	t.Helper()
	input := enc.EncodeToString([]byte(header)) + "." + enc.EncodeToString([]byte(payload))
	return input + "." + enc.EncodeToString(rawSign(t, priv, input))
}

// rawSign returns the 64-byte r||s signature of input.
func rawSign(t testing.TB, priv *ecdsa.PrivateKey, input string) []byte {
	t.Helper()
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("ecdsa.Sign: %v", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return sig
}

// header is the one header a token may have.
func header(kid string) string {
	return `{"alg":"ES256","kid":"` + kid + `","typ":"JWT"}`
}

// segments splits a three-segment token.
func segments(t testing.TB, token string) (h, p, s string) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d segments", len(parts))
	}
	return parts[0], parts[1], parts[2]
}

// withSignature replaces a token's signature with sig.
func withSignature(t testing.TB, token string, sig []byte) string {
	h, p, _ := segments(t, token)
	return h + "." + p + "." + enc.EncodeToString(sig)
}

// spareBitSet returns seg with the lowest bit of its last character set.
// When the segment's length leaves spare bits, that bit is one of them: a
// lenient decoder returns the same bytes, a canonical one refuses.
func spareBitSet(t testing.TB, seg string) string {
	t.Helper()
	if len(seg)%4 == 0 {
		t.Fatalf("a segment of length %d has no spare bits", len(seg))
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	v := strings.IndexByte(alphabet, seg[len(seg)-1])
	if v%2 == 1 {
		t.Fatalf("segment %q already has its lowest bit set", seg)
	}
	return seg[:len(seg)-1] + string(alphabet[v|1])
}

func p384Key(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return k
}

func wantErr(t testing.TB, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("want %v, got %v", want, err)
	}
}
