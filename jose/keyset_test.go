package jose_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/thehappieco/kit/jose"
)

func TestAKeySetLooksUpOnlyTheKidsItParsed(t *testing.T) {
	a, b, stranger := newKey(t), newKey(t), newKey(t)
	set, err := jose.ParseKeySet(publish(t, a, b))
	if err != nil {
		t.Fatalf("ParseKeySet: %v", err)
	}
	want := []string{a.ID, b.ID}
	slices.Sort(want)
	if !slices.Equal(set.Kids(), want) {
		t.Fatalf("Kids = %v, want %v", set.Kids(), want)
	}
	for _, k := range []*jose.Key{a, b} {
		if pub, ok := set.Lookup(k.ID); !ok || !pub.Equal(&k.Private.PublicKey) {
			t.Fatalf("Lookup(%s) = %v, %t; want its key", k.ID, pub, ok)
		}
	}
	for _, kid := range []string{stranger.ID, "", strings.ToUpper(a.ID), a.ID + "=", a.ID[:42], " " + a.ID} {
		if pub, ok := set.Lookup(kid); ok || pub != nil {
			t.Errorf("Lookup(%q) found a key", kid)
		}
	}

	// Verify takes the set's Lookup as is: a token signed by a key of the
	// set verifies, one signed by any other key is an unknown key.
	token, err := jose.Sign(a, jose.TypeJWT, claims{Sub: "u1"})
	if err != nil {
		t.Fatal(err)
	}
	var got claims
	if err := jose.Verify(token, jose.TypeJWT, set.Lookup, &got); err != nil || got.Sub != "u1" {
		t.Fatalf("Verify with the set: %v, %+v", err, got)
	}
	other, _ := jose.Sign(stranger, jose.TypeJWT, claims{Sub: "u1"})
	if err := jose.Verify(other, jose.TypeJWT, set.Lookup, nil); !errors.Is(err, jose.ErrUnknownKey) {
		t.Fatalf("a token by a key outside the set: %v, want ErrUnknownKey", err)
	}

	// No set holds nothing.
	var none *jose.KeySet
	if pub, ok := none.Lookup(a.ID); ok || pub != nil || none.Kids() != nil {
		t.Fatal("a nil set found a key")
	}
	if pub, ok := (&jose.KeySet{}).Lookup(a.ID); ok || pub != nil {
		t.Fatal("an empty set found a key")
	}
	if err := jose.Verify(token, jose.TypeJWT, none.Lookup, nil); !errors.Is(err, jose.ErrUnknownKey) {
		t.Fatalf("Verify with no set: %v, want ErrUnknownKey", err)
	}

	// A set ParseJWKS refuses is refused whole.
	for _, doc := range []string{`{"keys":[]}`, `{"keys":[{"kty":"EC"}]}`, `[]`, ``} {
		if s, err := jose.ParseKeySet([]byte(doc)); !errors.Is(err, jose.ErrKeySet) || s != nil {
			t.Errorf("ParseKeySet(%q) = %v, %v; want ErrKeySet", doc, s, err)
		}
	}
}
