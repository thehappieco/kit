package jose_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"math/big"
	"testing"

	"github.com/thehappieco/kit/jose"
)

func TestAMarshalledKeyParsesBackToTheSameSigner(t *testing.T) {
	k := newKey(t)
	raw, err := jose.MarshalPrivateKey(k)
	if err != nil {
		t.Fatalf("MarshalPrivateKey: %v", err)
	}
	if len(raw) != jose.PrivateKeyLen {
		t.Fatalf("%d bytes, want %d", len(raw), jose.PrivateKeyLen)
	}
	back, err := jose.ParsePrivateKey(k.ID, raw)
	if err != nil {
		t.Fatalf("ParsePrivateKey: %v", err)
	}
	if back.ID != k.ID || !back.Private.Equal(k.Private) {
		t.Fatal("the parsed key is not the marshalled one")
	}
	// It signs as the original, and the original's public key verifies it.
	token, err := jose.Sign(back, jose.TypeJWT, claims{Sub: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if err := jose.Verify(token, jose.TypeJWT, lookup(k), nil); err != nil {
		t.Fatalf("a token signed with the parsed key does not verify: %v", err)
	}
}

func TestAStoredKeyOpensOnlyAsTheKidThatNamesIt(t *testing.T) {
	k, other := newKey(t), newKey(t)
	raw, err := jose.MarshalPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	for name, kid := range map[string]string{
		"another key's kid": other.ID,
		"an empty kid":      "",
		"a kid in padding":  k.ID + "=",
		"a truncated kid":   k.ID[:42],
	} {
		if _, err := jose.ParsePrivateKey(kid, raw); !errors.Is(err, jose.ErrKey) {
			t.Errorf("%s: %v, want ErrKey", name, err)
		}
	}
}

func TestOnlyAP256ScalarParsesAsAPrivateKey(t *testing.T) {
	k := newKey(t)
	raw, err := jose.MarshalPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	n := elliptic.P256().Params().N
	for name, b := range map[string][]byte{
		"zero":        make([]byte, 32),
		"the order n": n.FillBytes(make([]byte, 32)),
		"n + 1":       new(big.Int).Add(n, big.NewInt(1)).FillBytes(make([]byte, 32)),
		"all ones":    bytes.Repeat([]byte{0xff}, 32),
		"31 bytes":    raw[1:],
		"33 bytes":    append([]byte{0}, raw...),
		"nothing":     nil,
		"a DER key":   append([]byte{0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20}, raw...),
	} {
		if _, err := jose.ParsePrivateKey(k.ID, b); !errors.Is(err, jose.ErrKey) {
			t.Errorf("%s: %v, want ErrKey", name, err)
		}
	}
}

func TestOnlyASigningKeyNamedByItsThumbprintIsMarshalled(t *testing.T) {
	k, other := newKey(t), newKey(t)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]*jose.Key{
		"nil":              nil,
		"no private half":  {ID: k.ID},
		"another key's ID": {ID: other.ID, Private: k.Private},
		"an empty ID":      {Private: k.Private},
		"a P-384 key":      {ID: k.ID, Private: p384},
	} {
		if raw, err := jose.MarshalPrivateKey(key); !errors.Is(err, jose.ErrKey) || raw != nil {
			t.Errorf("%s: %v, want ErrKey and nothing", name, err)
		}
	}
}
