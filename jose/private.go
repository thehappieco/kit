package jose

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"fmt"
)

// PrivateKeyLen is the size of a marshalled private key: the P-256 scalar,
// big-endian and zero-padded (SEC 1 section 2.3.7).
const PrivateKeyLen = coordLen

// MarshalPrivateKey returns the private scalar of k, PrivateKeyLen bytes, the
// form in which a signing key is sealed at rest; ParsePrivateKey reads it
// back. It refuses, with ErrKey, a key Sign would refuse: one that is not a
// P-256 private key whose ID is its own thumbprint. The caller clears the
// bytes after use.
func MarshalPrivateKey(k *Key) ([]byte, error) {
	if k == nil || k.Private == nil {
		return nil, ErrKey
	}
	if id := Thumbprint(&k.Private.PublicKey); id == "" || k.ID != id {
		return nil, fmt.Errorf("%w: ID is not the key's thumbprint", ErrKey)
	}
	raw, err := k.Private.Bytes()
	if err != nil || len(raw) != PrivateKeyLen {
		clear(raw)
		return nil, fmt.Errorf("%w: not a P-256 private key", ErrKey)
	}
	return raw, nil
}

// ParsePrivateKey rebuilds the signing key named kid from the scalar
// MarshalPrivateKey wrote. It refuses, with ErrKey, anything but exactly
// PrivateKeyLen bytes holding a scalar from 1 to n-1, and a key whose
// thumbprint is not kid, so bytes stored for one kid can never sign as
// another. It does not keep raw.
func ParsePrivateKey(kid string, raw []byte) (*Key, error) {
	if len(raw) != PrivateKeyLen {
		return nil, fmt.Errorf("%w: a private key of %d bytes, not %d", ErrKey, len(raw), PrivateKeyLen)
	}
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
	if err != nil {
		return nil, fmt.Errorf("%w: not a P-256 scalar", ErrKey)
	}
	if !isThumbprint(kid) || Thumbprint(&priv.PublicKey) != kid {
		return nil, fmt.Errorf("%w: the key is not the one kid names", ErrKey)
	}
	return &Key{ID: kid, Private: priv}, nil
}
