package jose_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/thehappieco/kit/jose"
)

// RFC 7515 Appendix A.3: an ES256 JWS and the P-256 key that made it.
const (
	rfcX     = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"
	rfcY     = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"
	rfcD     = "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"
	rfcToken = "eyJhbGciOiJFUzI1NiJ9" +
		".eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ" +
		".DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q"
)

// rfcKey is the Appendix A.3 key, also used wherever a test needs a fixed key.
func rfcKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	d, err := enc.DecodeString(rfcD)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d)
	if err != nil {
		t.Fatalf("ParseRawPrivateKey: %v", err)
	}
	point, _ := priv.PublicKey.Bytes()
	if enc.EncodeToString(point[1:33]) != rfcX || enc.EncodeToString(point[33:]) != rfcY {
		t.Fatal("the RFC 7515 A.3 private key does not match its published x and y")
	}
	return priv
}

func TestTheRFC7515AppendixA3SignatureVerifies(t *testing.T) {
	priv := rfcKey(t)
	h, p, s := segments(t, rfcToken)
	sig, err := enc.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := jose.VerifySignature(&priv.PublicKey, h+"."+p, sig); err != nil {
		t.Fatalf("the RFC example does not verify: %v", err)
	}
}

func TestTheRFC7515AppendixA3SignatureFailsOverAnyOtherInput(t *testing.T) {
	priv := rfcKey(t)
	h, p, s := segments(t, rfcToken)
	sig, _ := enc.DecodeString(s)
	for _, input := range []string{h + "." + p + "x", h + p, "." + p, h + "." + strings.ToUpper(p)} {
		if err := jose.VerifySignature(&priv.PublicKey, input, sig); err == nil {
			t.Errorf("the RFC signature verified over %q", input)
		}
	}
}

func TestTheRFC7515AppendixA3TokenIsRefusedForItsHeader(t *testing.T) {
	// Its header is {"alg":"ES256"}: correctly signed, but without the kid
	// and typ this profile requires, so it never reaches the key lookup.
	err := jose.Verify(rfcToken, jose.TypeJWT, lookupNever(t), nil)
	wantErr(t, err, jose.ErrHeader)
}

func TestTheThumbprintIsRFC7638OverTheRequiredECMembers(t *testing.T) {
	priv := rfcKey(t)
	// RFC 7638 section 3.1 worked through for an EC key instead of the RSA one in
	// the RFC: required members only, sorted, no whitespace, SHA-256.
	canonical := `{"crv":"P-256","kty":"EC","x":"` + rfcX + `","y":"` + rfcY + `"}`
	sum := sha256.Sum256([]byte(canonical))
	want := enc.EncodeToString(sum[:])

	if got := jose.Thumbprint(&priv.PublicKey); got != want {
		t.Fatalf("Thumbprint = %s, want %s", got, want)
	}
	if len(want) != 43 {
		t.Fatalf("a thumbprint is %d characters, want 43", len(want))
	}
	// The value other implementations publish for this key.
	if want != "oKIywvGUpTVTyxMQ3bwIIeQUudfr_CkLMjCE19ECD-U" {
		t.Fatalf("the thumbprint of the RFC's key is %s", want)
	}
}

func TestOnlyAValidP256KeyHasAThumbprint(t *testing.T) {
	if got := jose.Thumbprint(nil); got != "" {
		t.Errorf("nil key has thumbprint %q", got)
	}
	if got := jose.Thumbprint(&p384Key(t).PublicKey); got != "" {
		t.Errorf("P-384 key has thumbprint %q", got)
	}
}
