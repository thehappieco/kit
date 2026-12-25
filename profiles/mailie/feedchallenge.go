package mailie

import (
	"encoding/binary"
	"fmt"

	"github.com/google/uuid"

	"github.com/thehappieco/kit/hpke"
	"github.com/thehappieco/kit/profiles/platform"
	"github.com/thehappieco/kit/seal"
)

// The feed challenge (SPEC Appendix D). Before Mailie's server takes the feed
// key of a person's address book from a page, it sends the page 32 random
// bytes sealed to the account public key it pinned for the person, and the
// page answers with an HMAC under them (platform.FeedAccept, SPEC section
// 11.21). Only a page that holds the account key can open them, so neither a
// stolen session nor the platform can answer. That a challenge is used once,
// in its time and session, is Mailie's server's.
const (
	// FeedChallengeEpoch is the epoch of every feed challenge: an account key
	// has none, so the envelope's is always 1.
	FeedChallengeEpoch = 1
	// FeedChallengeLen is a sealed challenge's length: the 8-byte header, the
	// 32-byte encapsulated key, and the 32 bytes with their 16-byte tag.
	FeedChallengeLen = seal.DirectOverhead + KeyLen
)

// FeedChallengeBinding is what a feed challenge is bound to. The page takes
// SealID, Sub and BookID from what it holds itself, never from the answer
// that carries the challenge: a page that repeats them back binds nothing.
type FeedChallengeBinding struct {
	// SealID is the person's seal id, a lowercase UUIDv4: the challenge's
	// tenant.
	SealID string
	// ChallengeID names the challenge, a lowercase UUIDv4 the server draws.
	ChallengeID string
	// Sub is id.'s sub of the person, a lowercase UUID of any version.
	Sub string
	// BookID is the address book the page wants to feed, a lowercase UUIDv7.
	BookID string
}

// ids parses and checks the binding: the tenant, and the row's name.
func (b FeedChallengeBinding) ids() (tenant uuid.UUID, name []byte, err error) {
	tenant, err = parseUUIDv4(b.SealID, "seal id")
	if err != nil {
		return uuid.UUID{}, nil, err
	}
	challenge, err := parseUUIDv4(b.ChallengeID, "challenge id")
	if err != nil {
		return uuid.UUID{}, nil, err
	}
	if !platform.ValidSub(b.Sub) {
		return uuid.UUID{}, nil, fmt.Errorf("%w: the sub is not a lowercase UUID", ErrBinding)
	}
	if !validUUIDVersion(b.BookID, '7') {
		return uuid.UUID{}, nil, fmt.Errorf("%w: the book id is not a lowercase UUIDv7", ErrBinding)
	}
	sub, book := uuid.MustParse(b.Sub), uuid.MustParse(b.BookID)
	name = make([]byte, 0, 48)
	name = append(name, challenge[:]...)
	name = append(name, sub[:]...)
	return tenant, append(name, book[:]...), nil
}

// FeedChallengeRow is the row a feed challenge binds to:
//
//	Row(seal_id, challenge_id ‖ sub ‖ book_id)
//
// so a challenge opens only as itself, for its person's sub and its book.
func FeedChallengeRow(b FeedChallengeBinding) (uuid.UUID, error) {
	tenant, name, err := b.ids()
	if err != nil {
		return uuid.UUID{}, err
	}
	return seal.Row(tenant, name), nil
}

// FeedChallengeInfo is a feed challenge's HPKE info:
// "mlv1/feed_challenge/<seal_id>/1".
func FeedChallengeInfo(sealID string) ([]byte, error) {
	tenant, err := parseUUIDv4(sealID, "seal id")
	if err != nil {
		return nil, err
	}
	return seal.Info(KindFeedChallenge, tenant, FeedChallengeEpoch), nil
}

// FeedChallengeAAD is a feed challenge's additional data: "mlv1" ‖ 0x10 ‖
// seal_id (16) ‖ FeedChallengeRow (16) ‖ the direct envelope's header at
// epoch 1 (8), 45 bytes.
func FeedChallengeAAD(b FeedChallengeBinding) ([]byte, error) {
	tenant, name, err := b.ids()
	if err != nil {
		return nil, err
	}
	header := []byte{SealMagic[0], SealMagic[1], seal.Version, seal.SuiteV1, seal.ModeDirect, 0, 0, 0}
	binary.BigEndian.PutUint16(header[5:7], FeedChallengeEpoch)
	return seal.AAD(KindFeedChallenge, tenant, seal.Row(tenant, name), header), nil
}

// SealFeedChallenge seals a server's 32 random bytes to a person's account
// public key: the direct envelope of SPEC section 4.4 with kind 0x10 at
// FeedChallengeRow, at epoch 1, 88 bytes. A public key of low order is
// refused with an error matching seal.ErrInvalidKey: whoever handed it out
// could open the challenge. The challenge is the caller's to keep until it is
// answered, and to clear.
func SealFeedChallenge(recipientPublicKey []byte, b FeedChallengeBinding, challenge []byte) ([]byte, error) {
	tenant, name, err := b.ids()
	if err != nil {
		return nil, err
	}
	if len(challenge) != KeyLen {
		return nil, fmt.Errorf("%w: a feed challenge is %d bytes", ErrBinding, KeyLen)
	}
	pub, err := hpke.ParsePublicKey(recipientPublicKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", seal.ErrInvalidKey, err)
	}
	return seal.SealDirect(pub, KindFeedChallenge, tenant, seal.Row(tenant, name), FeedChallengeEpoch, challenge)
}

// OpenFeedChallenge opens a feed challenge with the person's account private
// key and returns its 32 bytes, which the caller clears once it has answered.
// The binding comes first (ErrBinding), then the header checks of SPEC
// section 4.1 (seal.ErrShort, ErrMagic, ErrVersion, ErrSuite, ErrMode); every
// other failure is seal.ErrAuthentication: another person, challenge, sub or
// book, another kind, a changed byte, and an envelope that authenticates at
// another epoch, with a reserved byte that is not zero, or around anything
// but 32 bytes, which no caller of SealFeedChallenge makes but anybody who
// knows the public key could.
func OpenFeedChallenge(account hpke.PrivateKey, b FeedChallengeBinding, sealed []byte) ([]byte, error) {
	tenant, name, err := b.ids()
	if err != nil {
		return nil, err
	}
	challenge, err := seal.OpenDirect(account, KindFeedChallenge, tenant, seal.Row(tenant, name), sealed)
	if err != nil {
		return nil, err
	}
	if CheckFeedChallengeShape(sealed) != nil {
		clear(challenge)
		return nil, seal.ErrAuthentication
	}
	return challenge, nil
}

// CheckFeedChallengeShape checks what a sealed challenge shows without the
// account key: 88 bytes, Mailie's magic, version 1, suite 1, direct mode,
// epoch 1 and a zero reserved byte. It does not say that the envelope is a
// challenge: the kind is in the additional data and the HPKE info alone, so a
// mailbox grant at epoch 1 has the same shape (CheckGrantShape), and nothing
// may be judged a challenge, or a grant, by it.
func CheckFeedChallengeShape(sealed []byte) error {
	if len(sealed) != FeedChallengeLen {
		return fmt.Errorf("%w: a feed challenge is %d bytes", ErrShape, FeedChallengeLen)
	}
	h, err := seal.ParseHeader(SealDomain(), sealed)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrShape, err)
	}
	if h.Mode != seal.ModeDirect || h.Epoch != FeedChallengeEpoch || sealed[7] != 0 {
		return fmt.Errorf("%w: a feed challenge is a direct envelope at epoch %d", ErrShape, FeedChallengeEpoch)
	}
	return nil
}
