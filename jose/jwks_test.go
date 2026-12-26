package jose_test

import (
	"crypto/ecdsa"
	"encoding/json"
	"strings"
	"testing"

	"github.com/thehappieco/kit/jose"
)

func publish(t testing.TB, keys ...*jose.Key) []byte {
	t.Helper()
	set := jose.JWKS{Keys: []jose.JWK{}}
	for _, k := range keys {
		set.Keys = append(set.Keys, k.Public().JWK())
	}
	b, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestAKeySetWePublishParsesBackToTheSameKeys(t *testing.T) {
	a, b := newKey(t), newKey(t)
	got, err := jose.ParseJWKS(publish(t, a, b))
	if err != nil {
		t.Fatalf("ParseJWKS: %v", err)
	}
	if len(got) != 2 || !got[a.ID].Equal(&a.Private.PublicKey) || !got[b.ID].Equal(&b.Private.PublicKey) {
		t.Fatalf("ParseJWKS = %v", got)
	}
}

func TestAPublishedJWKHasExactlyTheMembersOfAnES256SigningKey(t *testing.T) {
	k := newKey(t)
	b, _ := json.Marshal(k.Public().JWK())
	var m map[string]string
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	point, _ := k.Private.PublicKey.Bytes()
	want := map[string]string{
		"kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": k.ID,
		"x": enc.EncodeToString(point[1:33]), "y": enc.EncodeToString(point[33:]),
	}
	if len(m) != len(want) {
		t.Fatalf("JWK has members %v, want exactly %v", m, want)
	}
	for name, v := range want {
		if m[name] != v {
			t.Errorf("%s = %q, want %q", name, m[name], v)
		}
	}
}

func TestATokenVerifiesWithTheKeySetParsedFromWhatWePublish(t *testing.T) {
	k := newKey(t)
	keys, err := jose.ParseJWKS(publish(t, newKey(t), k))
	if err != nil {
		t.Fatal(err)
	}
	token, _ := jose.Sign(k, jose.TypeJWT, claims{Sub: "u1"})
	byKid := func(kid string) (*ecdsa.PublicKey, bool) { pub, ok := keys[kid]; return pub, ok }
	if err := jose.Verify(token, jose.TypeJWT, byKid, nil); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestAKeySetWithPrivateKeyMaterialIsRefused(t *testing.T) {
	k := newKey(t)
	// As a careless publisher would write it: the private scalar beside x and
	// y. A reader refuses the set rather than shrug and keep x and y.
	d, err := jose.MarshalPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	b := []byte(strings.Replace(string(publish(t, k)), `"kty":`, `"d":"`+enc.EncodeToString(d)+`","kty":`, 1))
	if !strings.Contains(string(b), `"d":`) {
		t.Fatalf("expected a private member in %s", b)
	}
	_, err = jose.ParseJWKS(b)
	wantErr(t, err, jose.ErrKeySet)
}

func TestAKeySetIsRefusedUnlessEveryKeyIsAThumbprintNamedES256SigningKey(t *testing.T) {
	k, other := newKey(t), newKey(t)
	good := k.Public().JWK()
	point, _ := k.Private.PublicKey.Bytes()

	// jwk renders good with some members changed; "" removes a member.
	jwk := func(changes ...string) string {
		m := map[string]string{
			"kty": good.Kty, "crv": good.Crv, "x": good.X, "y": good.Y,
			"kid": good.Kid, "use": good.Use, "alg": good.Alg,
		}
		for i := 0; i < len(changes); i += 2 {
			if changes[i+1] == "" {
				delete(m, changes[i])
			} else {
				m[changes[i]] = changes[i+1]
			}
		}
		b, _ := json.Marshal(m)
		return string(b)
	}
	goodJWK := jwk()
	inner := strings.TrimSuffix(strings.TrimPrefix(goodJWK, "{"), "}")
	set := func(keys ...string) string { return `{"keys":[` + strings.Join(keys, ",") + `]}` }

	cases := map[string]string{
		"kty RSA":                 set(jwk("kty", "RSA")),
		"kty OKP":                 set(jwk("kty", "OKP")),
		"crv P-384":               set(jwk("crv", "P-384")),
		"use enc":                 set(jwk("use", "enc")),
		"alg ES384":               set(jwk("alg", "ES384")),
		"alg none":                set(jwk("alg", "none")),
		"use missing":             set(jwk("use", "")),
		"alg missing":             set(jwk("alg", "")),
		"kid missing":             set(jwk("kid", "")),
		"x missing":               set(jwk("x", "")),
		"kid is a label":          set(jwk("kid", "signing-key-1")),
		"kid is another key's":    set(jwk("kid", other.ID)),
		"x of 31 bytes":           set(jwk("x", enc.EncodeToString(point[2:33]))),
		"x of 33 bytes":           set(jwk("x", enc.EncodeToString(point[0:33]))),
		"x padded":                set(jwk("x", good.X+"=")),
		"x with spare bits set":   set(jwk("x", spareBitSet(t, good.X))),
		"y equal to x, off curve": set(jwk("y", good.X)),
		"private member d":        set(`{` + inner + `,"d":"` + rfcD + `"}`),
		"extra member x5c":        set(`{` + inner + `,"x5c":"MIIB"}`),
		"extra member key_ops":    set(`{` + inner + `,"key_ops":"verify"}`),
		"member in upper case":    set(strings.Replace(goodJWK, `"kty"`, `"KTY"`, 1)),
		"repeated member":         set(`{` + inner + `,"kty":"EC"}`),
		"a number for a member":   set(`{` + strings.Replace(inner, `"kty":"EC"`, `"kty":2`, 1) + `}`),
		"a nested member":         set(`{` + strings.Replace(inner, `"kty":"EC"`, `"kty":{"v":"EC"}`, 1) + `}`),
		"repeated kid":            set(goodJWK, goodJWK),
		"one bad key among good":  set(publishedJWK(t, other), jwk("alg", "RS256"), goodJWK),
		"no keys":                 `{"keys":[]}`,
		"keys null":               `{"keys":null}`,
		"keys missing":            `{}`,
		"keys an object":          `{"keys":` + goodJWK + `}`,
		"keys repeated":           `{"keys":[` + goodJWK + `],"keys":[]}`,
		"another top member":      `{"keys":[` + goodJWK + `],"issuer":"x"}`,
		"a bare array":            `[` + goodJWK + `]`,
		"a bare key":              goodJWK,
		"trailing data":           set(goodJWK) + `{}`,
		"unterminated":            strings.TrimSuffix(set(goodJWK), "}"),
		"empty":                   ``,
		"not JSON":                `keys`,
		"too long":                `{"keys":[` + goodJWK + `]` + strings.Repeat(" ", 64<<10) + `}`,
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := jose.ParseJWKS([]byte(doc))
			if got != nil {
				t.Errorf("a refused set returned keys: %v", got)
			}
			wantErr(t, err, jose.ErrKeySet)
		})
	}

	if _, err := jose.ParseJWKS([]byte(set(goodJWK))); err != nil {
		t.Fatalf("the unmodified set is refused: %v", err)
	}
}

func publishedJWK(t testing.TB, k *jose.Key) string {
	t.Helper()
	b, err := json.Marshal(k.Public().JWK())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAnInvalidPublicKeyPublishesNoCoordinates(t *testing.T) {
	jwk := jose.PublicKey{ID: "x", Key: &p384Key(t).PublicKey}.JWK()
	if jwk.X != "" || jwk.Y != "" {
		t.Fatalf("a P-384 key published coordinates: %+v", jwk)
	}
	b, _ := json.Marshal(jose.JWKS{Keys: []jose.JWK{jwk}})
	_, err := jose.ParseJWKS(b)
	wantErr(t, err, jose.ErrKeySet)
}
