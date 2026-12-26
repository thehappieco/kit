package jose_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"math/big"
	"strings"
	"testing"

	"github.com/thehappieco/kit/jose"
)

func TestATokenWeSignVerifiesAndYieldsTheClaims(t *testing.T) {
	k := newKey(t)
	want := claims{Iss: "https://id.thehappie.co", Sub: "0b8f6c1e-3c39-4bde-9a51-2f3c0e1d7a10", Aud: "wappie-app", Exp: 1790000000}

	token, err := jose.Sign(k, jose.TypeJWT, want)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	var got claims
	if err := jose.Verify(token, jose.TypeJWT, lookup(k), &got); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got != want {
		t.Fatalf("claims changed in transit: got %+v, want %+v", got, want)
	}
}

func TestTheSignedHeaderIsExactlyAlgKidTyp(t *testing.T) {
	k := newKey(t)
	token, _ := jose.Sign(k, jose.TypeJWT, claims{})
	h, _, _ := segments(t, token)
	raw, _ := enc.DecodeString(h)
	if got, want := string(raw), header(k.ID); got != want {
		t.Fatalf("header = %s, want %s", got, want)
	}
}

func TestTheSignatureIsRawRAndSOfSixtyFourBytes(t *testing.T) {
	k := newKey(t)
	token, _ := jose.Sign(k, jose.TypeJWT, claims{})
	_, _, s := segments(t, token)
	sig, _ := enc.DecodeString(s)
	if len(sig) != 64 {
		t.Fatalf("signature is %d bytes, want 64 (r||s, not DER)", len(sig))
	}
}

func TestGenerateKeyNamesTheKeyByItsThumbprint(t *testing.T) {
	k := newKey(t)
	if k.ID != jose.Thumbprint(&k.Private.PublicKey) || len(k.ID) != 43 {
		t.Fatalf("ID %q is not the key's thumbprint", k.ID)
	}
	if pub := k.Public(); pub.ID != k.ID || !pub.Key.Equal(&k.Private.PublicKey) {
		t.Fatal("Public does not return the same key under the same ID")
	}
}

func TestASignatureWhoseRorSStartsWithZeroKeepsItsLength(t *testing.T) {
	// One signature in 128 has a zero leading byte in r or s. A signer that
	// trims it, or a verifier that expects it trimmed, fails only then. The
	// kit's TypeScript tests check one with the browsers' WebCrypto.
	k := newKey(t)
	for i := 0; i < 20000; i++ {
		token, err := jose.Sign(k, jose.TypeJWT, claims{Sub: "u1"})
		if err != nil {
			t.Fatal(err)
		}
		_, _, s := segments(t, token)
		sig, _ := enc.DecodeString(s)
		if sig[0] != 0 && sig[32] != 0 {
			continue
		}
		if err := jose.Verify(token, jose.TypeJWT, lookup(k), nil); err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if len(sig) != 64 {
			t.Fatalf("a signature of %d bytes", len(sig))
		}
		return
	}
	t.Fatal("no signature with a leading zero byte in 20000 tries")
}

func TestTheVerifierRejectsAnyHeaderButAlgKidTyp(t *testing.T) {
	k := newKey(t)
	other := newKey(t)
	kid := k.ID
	cases := []struct{ name, header string }{
		{"alg none", `{"alg":"none","kid":"KID","typ":"JWT"}`},
		{"alg HS256", `{"alg":"HS256","kid":"KID","typ":"JWT"}`},
		{"alg ES384", `{"alg":"ES384","kid":"KID","typ":"JWT"}`},
		{"alg lower case", `{"alg":"es256","kid":"KID","typ":"JWT"}`},
		{"alg with a space", `{"alg":"ES256 ","kid":"KID","typ":"JWT"}`},
		{"alg missing", `{"kid":"KID","typ":"JWT"}`},
		{"kid missing", `{"alg":"ES256","typ":"JWT"}`},
		{"typ missing", `{"alg":"ES256","kid":"KID"}`},
		{"typ lower case", `{"alg":"ES256","kid":"KID","typ":"jwt"}`},
		{"typ JOSE", `{"alg":"ES256","kid":"KID","typ":"JOSE"}`},
		{"typ at+jwt", `{"alg":"ES256","kid":"KID","typ":"at+jwt"}`},
		{"jku", `{"alg":"ES256","jku":"https://attacker.example/jwks","kid":"KID","typ":"JWT"}`},
		{"x5u", `{"alg":"ES256","kid":"KID","typ":"JWT","x5u":"https://attacker.example/cert"}`},
		{"x5c", `{"alg":"ES256","kid":"KID","typ":"JWT","x5c":["MIIB"]}`},
		{"x5t", `{"alg":"ES256","kid":"KID","typ":"JWT","x5t":"abc"}`},
		{"jwk", `{"alg":"ES256","jwk":{"kty":"EC","crv":"P-256","x":"` + rfcX + `","y":"` + rfcY + `"},"kid":"KID","typ":"JWT"}`},
		{"crit", `{"alg":"ES256","crit":["exp"],"kid":"KID","typ":"JWT"}`},
		{"cty", `{"alg":"ES256","cty":"JWT","kid":"KID","typ":"JWT"}`},
		{"b64 false", `{"alg":"ES256","b64":false,"kid":"KID","typ":"JWT"}`},
		{"zip", `{"alg":"ES256","kid":"KID","typ":"JWT","zip":"DEF"}`},
		{"enc", `{"alg":"ES256","enc":"A256GCM","kid":"KID","typ":"JWT"}`},
		{"nonce", `{"alg":"ES256","kid":"KID","nonce":"n","typ":"JWT"}`},
		{"empty member name", `{"":"x","alg":"ES256","kid":"KID","typ":"JWT"}`},
		{"upper case member name", `{"ALG":"ES256","kid":"KID","typ":"JWT"}`},
		{"title case kid", `{"alg":"ES256","Kid":"KID","typ":"JWT"}`},
		{"repeated alg, second none", `{"alg":"ES256","alg":"none","kid":"KID","typ":"JWT"}`},
		{"repeated alg, same value", `{"alg":"ES256","alg":"ES256","kid":"KID","typ":"JWT"}`},
		{"repeated kid", `{"alg":"ES256","kid":"OTHER","kid":"KID","typ":"JWT"}`},
		{"kid a number", `{"alg":"ES256","kid":7,"typ":"JWT"}`},
		{"kid null", `{"alg":"ES256","kid":null,"typ":"JWT"}`},
		{"kid an object", `{"alg":"ES256","kid":{"id":"KID"},"typ":"JWT"}`},
		{"alg an array", `{"alg":["ES256"],"kid":"KID","typ":"JWT"}`},
		{"kid not a thumbprint", `{"alg":"ES256","kid":"key-1","typ":"JWT"}`},
		{"kid padded", `{"alg":"ES256","kid":"KID=","typ":"JWT"}`},
		{"kid with spare bits set", `{"alg":"ES256","kid":"` + spareBitSet(t, kid) + `","typ":"JWT"}`},
		{"kid in the standard alphabet", `{"alg":"ES256","kid":"` + strings.NewReplacer("-", "+", "_", "/").Replace("-"+kid[1:]) + `","typ":"JWT"}`},
		{"empty object", `{}`},
		{"array", `[{"alg":"ES256","kid":"KID","typ":"JWT"}]`},
		{"null", `null`},
		{"string", `"ES256"`},
		{"empty", ``},
		{"not JSON", `{alg:ES256,kid:KID,typ:JWT}`},
		{"unterminated", `{"alg":"ES256","kid":"KID","typ":"JWT"`},
		{"second object after", `{"alg":"ES256","kid":"KID","typ":"JWT"}{}`},
		{"garbage after", `{"alg":"ES256","kid":"KID","typ":"JWT"} x`},
		{"comma after", `{"alg":"ES256","kid":"KID","typ":"JWT"},`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := strings.NewReplacer("KID", kid, "OTHER", other.ID).Replace(c.header)
			token := signRaw(t, k.Private, h, `{"sub":"u1"}`)
			wantErr(t, jose.Verify(token, jose.TypeJWT, lookupNever(t), nil), jose.ErrHeader)
		})
	}
}

func TestATokenCarryingItsOwnKeyIsRefused(t *testing.T) {
	// The classic attack: a token that brings the key it should be checked
	// with, as ACME's do.
	k := newKey(t)
	jwk, err := json.Marshal(k.Public().JWK())
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{
		`{"alg":"ES256","jwk":` + string(jwk) + `,"typ":"JWT"}`,
		`{"alg":"ES256","jwk":` + string(jwk) + `,"kid":"` + k.ID + `","typ":"JWT"}`,
	} {
		token := signRaw(t, k.Private, h, `{"sub":"u1"}`)
		wantErr(t, jose.Verify(token, jose.TypeJWT, lookupNever(t), nil), jose.ErrHeader)
	}
}

func TestHeaderMemberOrderAndWhitespaceDoNotMatter(t *testing.T) {
	k := newKey(t)
	h := ` { "typ" : "JWT" , "kid" : "` + k.ID + `" , "alg" : "ES256" } `
	token := signRaw(t, k.Private, h, `{"sub":"u1"}`)
	if err := jose.Verify(token, jose.TypeJWT, lookup(k), nil); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestNonCanonicalEncodingsAreRejected(t *testing.T) {
	k := newKey(t)
	// A 2-byte payload encodes to 3 characters, leaving spare bits; so do the
	// 79-byte header and the 64-byte signature.
	token := signRaw(t, k.Private, header(k.ID), `{}`)
	if err := jose.Verify(token, jose.TypeJWT, lookup(k), nil); err != nil {
		t.Fatalf("the unmodified token does not verify: %v", err)
	}
	h, p, s := segments(t, token)
	cases := map[string]string{
		"empty":                      "",
		"one segment":                h,
		"two segments":               h + "." + p,
		"four segments":              token + "." + s,
		"five segments, like a JWE":  h + ".." + p + ".." + s,
		"trailing dot":               token + ".",
		"leading dot":                "." + token,
		"header padded":              h + "==" + "." + p + "." + s,
		"payload padded":             h + "." + p + "=" + "." + s,
		"signature padded":           h + "." + p + "." + s + "==",
		"newline in header":          h[:10] + "\n" + h[10:] + "." + p + "." + s,
		"CRLF in signature":          h + "." + p + "." + s[:10] + "\r\n" + s[10:],
		"space in payload":           h + "." + p[:1] + " " + p[1:] + "." + s,
		"standard alphabet":          h + "." + p + "." + "+" + s[1:],
		"header spare bits set":      spareBitSet(t, h) + "." + p + "." + s,
		"payload spare bits set":     h + "." + spareBitSet(t, p) + "." + s,
		"signature spare bits set":   h + "." + p + "." + spareBitSet(t, s),
		"impossible header length":   "e" + "." + p + "." + s,
		"non-ASCII in header":        h + "é" + "." + p + "." + s,
		"surrounding whitespace":     " " + token + " ",
		"a JSON serialization":       `{"payload":"` + p + `","protected":"` + h + `","signature":"` + s + `"}`,
		"header and payload swapped": p + "." + h + "." + s,
	}
	for name, token := range cases {
		t.Run(name, func(t *testing.T) {
			err := jose.Verify(token, jose.TypeJWT, lookupNever(t), nil)
			if name == "header and payload swapped" {
				wantErr(t, err, jose.ErrHeader) // {} is canonical, just not a header
				return
			}
			wantErr(t, err, jose.ErrMalformed)
		})
	}
}

func TestATamperedTokenDoesNotVerify(t *testing.T) {
	k := newKey(t)
	token, _ := jose.Sign(k, jose.TypeJWT, claims{Sub: "alice", Aud: "wappie-app"})
	h, _, s := segments(t, token)

	forged := h + "." + enc.EncodeToString([]byte(`{"iss":"","sub":"bob","aud":"wappie-app","exp":0}`)) + "." + s
	wantErr(t, jose.Verify(forged, jose.TypeJWT, lookup(k), nil), jose.ErrSignature)

	sig, _ := enc.DecodeString(s)
	for _, i := range []int{0, 31, 32, 63} {
		bad := append([]byte(nil), sig...)
		bad[i] ^= 0x01
		wantErr(t, jose.Verify(withSignature(t, token, bad), jose.TypeJWT, lookup(k), nil), jose.ErrSignature)
	}
}

func TestATokenDoesNotVerifyUnderAnotherKey(t *testing.T) {
	k, other := newKey(t), newKey(t)
	token, _ := jose.Sign(k, jose.TypeJWT, claims{Sub: "u1"})
	wrong := func(string) (*ecdsa.PublicKey, bool) { return &other.Private.PublicKey, true }
	wantErr(t, jose.Verify(token, jose.TypeJWT, wrong, nil), jose.ErrSignature)
}

func TestAHeaderNamingAnotherKeyDoesNotVerify(t *testing.T) {
	// Signed by k, but the header claims to be other's: the signature covers
	// the header, so relabelling a token is a forgery like any other.
	k, other := newKey(t), newKey(t)
	token := signRaw(t, k.Private, header(other.ID), `{"sub":"u1"}`)
	wantErr(t, jose.Verify(token, jose.TypeJWT, lookup(k, other), nil), jose.ErrSignature)
}

func TestAnUnknownOrUnusableKidIsReportedAsUnknownKey(t *testing.T) {
	k := newKey(t)
	token, _ := jose.Sign(k, jose.TypeJWT, claims{Sub: "u1"})
	lookups := map[string]func(string) (*ecdsa.PublicKey, bool){
		"not found":      func(string) (*ecdsa.PublicKey, bool) { return nil, false },
		"found but nil":  func(string) (*ecdsa.PublicKey, bool) { return nil, true },
		"a P-384 key":    func(string) (*ecdsa.PublicKey, bool) { return &p384Key(t).PublicKey, true },
		"another kid's":  lookup(newKey(t)),
		"empty key set":  lookup(),
		"key without ok": func(string) (*ecdsa.PublicKey, bool) { return &k.Private.PublicKey, false },
	}
	for name, keys := range lookups {
		t.Run(name, func(t *testing.T) {
			wantErr(t, jose.Verify(token, jose.TypeJWT, keys, nil), jose.ErrUnknownKey)
		})
	}
}

func TestTheLookupIsAskedForTheHeaderKid(t *testing.T) {
	k := newKey(t)
	token, _ := jose.Sign(k, jose.TypeJWT, claims{})
	var asked []string
	keys := func(kid string) (*ecdsa.PublicKey, bool) {
		asked = append(asked, kid)
		return lookup(k)(kid)
	}
	if err := jose.Verify(token, jose.TypeJWT, keys, nil); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 1 || asked[0] != k.ID {
		t.Fatalf("lookup asked for %q, want exactly [%s]", asked, k.ID)
	}
}

func TestASignatureThatIsNotSixtyFourBytesIsRejected(t *testing.T) {
	k := newKey(t)
	token, _ := jose.Sign(k, jose.TypeJWT, claims{Sub: "u1"})
	h, p, _ := segments(t, token)
	digest := sha256.Sum256([]byte(h + "." + p))
	der, err := ecdsa.SignASN1(rand.Reader, k.Private, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	good := rawSign(t, k.Private, h+"."+p)
	sigs := map[string][]byte{
		"DER, as crypto/ecdsa produces": der,
		"empty":                         {},
		"63 bytes":                      good[:63],
		"65 bytes":                      append(append([]byte(nil), good...), 0),
		"r only":                        good[:32],
		"128 bytes":                     append(append([]byte(nil), good...), good...),
	}
	for name, sig := range sigs {
		t.Run(name, func(t *testing.T) {
			wantErr(t, jose.Verify(withSignature(t, token, sig), jose.TypeJWT, lookupNever(t), nil), jose.ErrSignature)
		})
	}
}

func TestRAndSOutsideOneToNMinusOneAreRejected(t *testing.T) {
	k := newKey(t)
	token, _ := jose.Sign(k, jose.TypeJWT, claims{Sub: "u1"})
	_, _, s := segments(t, token)
	good, _ := enc.DecodeString(s)
	n := elliptic.P256().Params().N
	top := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))
	put := func(r, s *big.Int) []byte {
		sig := append([]byte(nil), good...)
		if r != nil {
			r.FillBytes(sig[:32])
		}
		if s != nil {
			s.FillBytes(sig[32:])
		}
		return sig
	}
	sigs := map[string][]byte{
		"r = 0":         put(big.NewInt(0), nil),
		"s = 0":         put(nil, big.NewInt(0)),
		"r = n":         put(n, nil),
		"s = n":         put(nil, n),
		"r = 2^256 - 1": put(top, nil),
		"s = 2^256 - 1": put(nil, top),
		"all zero":      make([]byte, 64),
	}
	for name, sig := range sigs {
		t.Run(name, func(t *testing.T) {
			wantErr(t, jose.Verify(withSignature(t, token, sig), jose.TypeJWT, lookup(k), nil), jose.ErrSignature)
		})
	}
}

func TestAHighSSignatureIsAccepted(t *testing.T) {
	// ES256 does not require low S, and neither does this verifier: (r, n-s)
	// verifies as well as (r, s). That is why a token is identified by its
	// jti, never by its bytes.
	k := newKey(t)
	token, _ := jose.Sign(k, jose.TypeJWT, claims{Sub: "u1"})
	_, _, s := segments(t, token)
	sig, _ := enc.DecodeString(s)
	n := elliptic.P256().Params().N
	flipped := new(big.Int).Sub(n, new(big.Int).SetBytes(sig[32:]))
	twin := append([]byte(nil), sig...)
	flipped.FillBytes(twin[32:])
	if err := jose.Verify(withSignature(t, token, twin), jose.TypeJWT, lookup(k), nil); err != nil {
		t.Fatalf("the (r, n-s) twin does not verify: %v", err)
	}
}

func TestATokenOfExactlyMaxLenVerifiesAndOneByteMoreDoesNot(t *testing.T) {
	k := newKey(t)
	h := enc.EncodedLen(len(header(k.ID)))
	tokenOfLen := func(want int) string {
		for n := 0; n < jose.MaxTokenLen; n++ {
			payload := `{"pad":"` + strings.Repeat("a", n) + `"}`
			if h+1+enc.EncodedLen(len(payload))+1+86 == want {
				token := signRaw(t, k.Private, header(k.ID), payload)
				if len(token) != want {
					t.Fatalf("built a token of %d bytes, want %d", len(token), want)
				}
				return token
			}
		}
		t.Fatalf("no padding gives a token of %d bytes", want)
		return ""
	}
	if err := jose.Verify(tokenOfLen(jose.MaxTokenLen), jose.TypeJWT, lookup(k), nil); err != nil {
		t.Fatalf("a token of exactly %d bytes: %v", jose.MaxTokenLen, err)
	}
	wantErr(t, jose.Verify(tokenOfLen(jose.MaxTokenLen+1), jose.TypeJWT, lookupNever(t), nil), jose.ErrMalformed)
}

func TestSignRefusesClaimsThatWouldExceedMaxLen(t *testing.T) {
	k := newKey(t)
	_, err := jose.Sign(k, jose.TypeJWT, map[string]string{"pad": strings.Repeat("a", jose.MaxTokenLen)})
	wantErr(t, err, jose.ErrClaims)
}

func TestThePayloadMustBeAJSONObject(t *testing.T) {
	k := newKey(t)
	for _, payload := range []string{``, `[]`, `null`, `"sub"`, `42`, `{`, `{"sub":"u1"}x`, `{"sub":"u1"}{}`, `{"sub":"u1",}`} {
		t.Run(payload, func(t *testing.T) {
			token := signRaw(t, k.Private, header(k.ID), payload)
			wantErr(t, jose.Verify(token, jose.TypeJWT, lookup(k), nil), jose.ErrMalformed)
			var c claims
			wantErr(t, jose.Verify(token, jose.TypeJWT, lookup(k), &c), jose.ErrMalformed)
		})
	}
}

func TestClaimsOfTheWrongTypeAreMalformed(t *testing.T) {
	k := newKey(t)
	// An aud array where the profile has a string, an exp that is not a number.
	for _, payload := range []string{`{"aud":["wappie-app"]}`, `{"exp":"soon"}`} {
		token := signRaw(t, k.Private, header(k.ID), payload)
		var c claims
		wantErr(t, jose.Verify(token, jose.TypeJWT, lookup(k), &c), jose.ErrMalformed)
	}
}

func TestUnknownClaimsAreIgnored(t *testing.T) {
	k := newKey(t)
	token := signRaw(t, k.Private, header(k.ID), `{"sub":"u1","product_key":"abc","amr":["pwd"]}`)
	var c claims
	if err := jose.Verify(token, jose.TypeJWT, lookup(k), &c); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if c.Sub != "u1" {
		t.Fatalf("sub = %q", c.Sub)
	}
}

func TestSignRefusesAKeyNotNamedByItsThumbprint(t *testing.T) {
	k := newKey(t)
	p384 := p384Key(t)
	keys := map[string]*jose.Key{
		"nil key":                   nil,
		"no private key":            {ID: k.ID},
		"ID is a label":             {ID: "signing-key-1", Private: k.Private},
		"ID is another key's":       {ID: newKey(t).ID, Private: k.Private},
		"empty ID":                  {Private: k.Private},
		"P-384 key":                 {ID: jose.Thumbprint(&p384.PublicKey), Private: p384},
		"P-384 key with a P-256 ID": {ID: k.ID, Private: p384},
	}
	for name, key := range keys {
		t.Run(name, func(t *testing.T) {
			_, err := jose.Sign(key, jose.TypeJWT, claims{})
			wantErr(t, err, jose.ErrKey)
		})
	}
}

func TestSignRefusesClaimsThatAreNotAJSONObject(t *testing.T) {
	k := newKey(t)
	var nilMap map[string]any
	for name, c := range map[string]any{
		"string":        "sub",
		"number":        42,
		"array":         []string{"sub"},
		"nil":           nil,
		"nil map":       nilMap,
		"unmarshalable": map[string]any{"ch": make(chan int)},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := jose.Sign(k, jose.TypeJWT, c)
			wantErr(t, err, jose.ErrClaims)
		})
	}
}

func TestTwoSignaturesOfTheSameClaimsDiffer(t *testing.T) {
	k := newKey(t)
	a, _ := jose.Sign(k, jose.TypeJWT, claims{Sub: "u1"})
	b, _ := jose.Sign(k, jose.TypeJWT, claims{Sub: "u1"})
	// Equal signatures would mean a repeated nonce, which leaks the key.
	if a == b {
		t.Fatal("two signatures are identical: the ECDSA nonce is not random")
	}
}
