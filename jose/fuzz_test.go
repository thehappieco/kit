package jose_test

import (
	"crypto/ecdsa"
	"errors"
	"strings"
	"testing"

	"github.com/thehappieco/kit/jose"
)

// FuzzVerify feeds arbitrary tokens to Verify under one fixed key (the RFC
// 7515 A.3 key, so the corpus means the same thing on every run). Verify must
// not panic, every refusal must carry one of its four errors, and anything it
// accepts must be in the one canonical spelling.
func FuzzVerify(f *testing.F) {
	priv := rfcKey(f)
	k := &jose.Key{ID: jose.Thumbprint(&priv.PublicKey), Private: priv}
	good, err := jose.Sign(k, jose.TypeJWT, claims{Iss: "https://id.thehappie.co", Sub: "u1", Aud: "wappie-app", Exp: 1790000000})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add(rfcToken)
	f.Add(signRaw(f, priv, header(k.ID), `{}`))
	f.Add(signRaw(f, priv, `{"alg":"ES256","jku":"https://a.example","kid":"`+k.ID+`","typ":"JWT"}`, `{}`))
	f.Add(signRaw(f, priv, `{"alg":"ES256","alg":"none","kid":"`+k.ID+`","typ":"JWT"}`, `{}`))
	f.Add(signRaw(f, priv, header(k.ID), `[]`))
	f.Add(strings.Replace(good, ".", "..", 1))
	f.Add("..")
	f.Add("")

	keys := func(kid string) (*ecdsa.PublicKey, bool) {
		if kid == k.ID {
			return &priv.PublicKey, true
		}
		return nil, false
	}
	f.Fuzz(func(t *testing.T, token string) {
		var c claims
		err := jose.Verify(token, jose.TypeJWT, keys, &c)
		if err != nil {
			if !errors.Is(err, jose.ErrMalformed) && !errors.Is(err, jose.ErrHeader) &&
				!errors.Is(err, jose.ErrUnknownKey) && !errors.Is(err, jose.ErrSignature) {
				t.Fatalf("unclassified error: %v", err)
			}
			return
		}
		if len(token) > jose.MaxTokenLen {
			t.Fatalf("accepted a token of %d bytes", len(token))
		}
		parts := strings.Split(token, ".")
		if len(parts) != 3 {
			t.Fatalf("accepted %d segments", len(parts))
		}
		for _, seg := range parts {
			raw, err := enc.DecodeString(seg)
			if err != nil || enc.EncodeToString(raw) != seg {
				t.Fatalf("accepted a non-canonical segment %q", seg)
			}
		}
	})
}

// FuzzParseHeader goes straight at the header's JSON reader, without base64
// or a signature in the way.
func FuzzParseHeader(f *testing.F) {
	kid := jose.Thumbprint(&rfcKey(f).PublicKey)
	f.Add([]byte(header(kid)))
	f.Add([]byte(` { "typ":"JWT", "alg":"ES256", "kid":"` + kid + `" } `))
	f.Add([]byte(`{"alg":"ES256","kid":"` + kid + `","typ":"JWT","crit":["exp"]}`))
	f.Add([]byte(`{"alg":"ES256","kid":"` + kid + `","typ":"JWT"}{}`))
	f.Add([]byte(`{"alg":"ES256","kid":"` + kid + `","typ":"JWT"}`))
	f.Add([]byte(`{"alg":"ES256","kid":{"a":[[[[[]]]]]},"typ":"JWT"}`))
	f.Add([]byte(`{"alg":"ES256"}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		got, err := jose.ParseHeader(raw, jose.TypeJWT)
		if err != nil {
			if !errors.Is(err, jose.ErrHeader) {
				t.Fatalf("unclassified error: %v", err)
			}
			return
		}
		// Whatever was accepted names a thumbprint-shaped kid, and the
		// canonical header for that kid is accepted with the same kid.
		again, err := jose.ParseHeader([]byte(header(got)), jose.TypeJWT)
		if err != nil || again != got || len(got) != 43 {
			t.Fatalf("accepted %q with kid %q, but its canonical form gives %q, %v", raw, got, again, err)
		}
	})
}

// FuzzParseJWKS feeds arbitrary documents to ParseJWKS. It must not panic,
// must refuse only with ErrKeySet, and every key it returns must be named by
// its own thumbprint.
func FuzzParseJWKS(f *testing.F) {
	k := &jose.Key{ID: jose.Thumbprint(&rfcKey(f).PublicKey), Private: rfcKey(f)}
	f.Add(publish(f, k))
	f.Add([]byte(`{"keys":[]}`))
	f.Add([]byte(`{"keys":[{"kty":"EC","crv":"P-256","x":"` + rfcX + `","y":"` + rfcY + `","d":"` + rfcD + `"}]}`))
	f.Add([]byte(`{"keys":[{"kty":"EC","crv":"P-256","x":"` + rfcX + `","y":"` + rfcY + `","kid":"` + k.ID + `","use":"sig","alg":"ES256"}]}`))
	f.Fuzz(func(t *testing.T, doc []byte) {
		keys, err := jose.ParseJWKS(doc)
		if err != nil {
			if !errors.Is(err, jose.ErrKeySet) {
				t.Fatalf("unclassified error: %v", err)
			}
			return
		}
		if len(keys) == 0 {
			t.Fatal("accepted a set with no keys")
		}
		for kid, pub := range keys {
			if jose.Thumbprint(pub) != kid {
				t.Fatalf("kid %q does not name its key", kid)
			}
		}
	})
}
