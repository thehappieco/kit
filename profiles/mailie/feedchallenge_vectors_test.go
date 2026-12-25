package mailie_test

// The feed challenge's vectors (SPEC Appendix D),
// vectors/mailie/golden/feed-challenge-go.json, which the kit's own Go wrote:
//
//   - TestFeedChallengeVectors runs every case through this package;
//   - TestTheKitWritesTheFeedChallengeVectorsAgain builds the file again, on
//     any toolchain, since nothing in it is random: every key, id and
//     ephemeral key is SHA-256 of a fixed label;
//   - TestWriteTheFeedChallengeVectors writes it where it is missing, and
//     never changes one that is there.
//
// SealFeedChallenge draws its own ephemeral key, so the recorded seals are
// internal/forge's under a recorded one, over this package's info and
// additional data: Go opens them, and TypeScript replays them byte for byte.

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/thehappieco/kit/hpke"
	"github.com/thehappieco/kit/internal/forge"
	"github.com/thehappieco/kit/profiles/mailie"
	"github.com/thehappieco/kit/seal"
	"github.com/thehappieco/kit/vectors"
)

const (
	fcDir  = "mailie/golden"
	fcFile = "feed-challenge-go.json"
)

// The ids of the vectors, beside those of keyscheme_vectors_test.go.
var (
	fcChallenge      = uuid4("feed challenge/id")
	fcOtherChallenge = uuid4("feed challenge/another id")
	fcOtherSub       = "019a8b2c-3d4e-7f60-8a71-b2c3d4e5f609"
	fcBook           = "019b0c3d-4e5f-7061-92a3-b4c5d6e7f801"
	fcOtherBook      = "019b0c3d-4e5f-7061-92a3-b4c5d6e7f802"
	fcSecret         = digest("feed challenge/the 32 bytes")
	fcOtherSecret    = digest("feed challenge/other 32 bytes")
)

// fcSealAt is a direct envelope of Mailie's domain with the header given,
// whatever it says, sealed under the ephemeral key of a label.
func fcSealAt(t testing.TB, label string, recipient []byte, info, aadPrefix, header, plaintext []byte) []byte {
	t.Helper()
	sealed, err := forge.SealBase(recipient, digest("feed challenge/ephemeral/"+label), info, append(bytes.Clone(aadPrefix), header...), plaintext)
	if err != nil {
		t.Fatal(err)
	}
	return append(bytes.Clone(header), sealed...)
}

func buildFeedChallenge(t *testing.T) *ksFile {
	b := &builder{t: t}
	alicePub, bobPub, m1Pub := public(t, aliceKey), public(t, bobKey), public(t, mailbox1)
	keys := map[string]ksKey{
		"alice": {std(aliceKey), std(alicePub)},
		"bob":   {std(bobKey), std(bobPub)},
	}
	b.ok("mailie/feed-challenge/kind-name", "seal.kind_name", map[string]any{"kind": 0x10}, map[string]any{"name": mailie.KindFeedChallenge.String()})

	in := func(sealID, challengeID, sub, bookID string) map[string]any {
		return map[string]any{"seal_id": sealID, "challenge_id": challengeID, "sub": sub, "book_id": bookID}
	}
	binding := func(m map[string]any) mailie.FeedChallengeBinding {
		return mailie.FeedChallengeBinding{SealID: m["seal_id"].(string), ChallengeID: m["challenge_id"].(string), Sub: m["sub"].(string), BookID: m["book_id"].(string)}
	}
	own := in(aliceSeal, fcChallenge, sub, fcBook)

	// The row, the info and the additional data.
	for _, r := range []struct {
		name string
		in   map[string]any
	}{
		{"alice", own},
		{"another-person", with(own, "seal_id", bobSeal)},
		{"another-challenge", with(own, "challenge_id", fcOtherChallenge)},
		{"another-sub", with(own, "sub", fcOtherSub)},
		{"another-book", with(own, "book_id", fcOtherBook)},
		{"a-sub-of-version-4", with(own, "sub", subV4)},
	} {
		row := must[uuid.UUID](t)(mailie.FeedChallengeRow(binding(r.in)))
		b.ok("mailie/feed-challenge-row/"+r.name, "mailie.feed_challenge_row", r.in, map[string]any{"row": row.String()})
		aad := must[[]byte](t)(mailie.FeedChallengeAAD(binding(r.in)))
		b.ok("mailie/feed-challenge-aad/"+r.name, "mailie.feed_challenge_aad", r.in, map[string]any{"aad_b64": std(aad)})
	}
	for _, r := range []struct{ name, seal string }{{"alice", aliceSeal}, {"bob", bobSeal}} {
		info := must[[]byte](t)(mailie.FeedChallengeInfo(r.seal))
		b.ok("mailie/feed-challenge-info/"+r.name, "mailie.feed_challenge_info", map[string]any{"seal_id": r.seal}, map[string]any{"info_b64": std(info), "info": string(info)})
	}
	b.refuse("mailie/feed-challenge-info/refuses/seal-id-in-upper-case", "mailie.feed_challenge_info", map[string]any{"seal_id": upperID}, "binding")
	b.refuse("mailie/feed-challenge-info/refuses/seal-id-a-uuidv7", "mailie.feed_challenge_info", map[string]any{"seal_id": v7ID}, "binding")
	badBindings := []struct {
		name string
		in   map[string]any
	}{
		{"seal-id-a-uuidv7", with(own, "seal_id", v7ID)},
		{"seal-id-in-upper-case", with(own, "seal_id", upperID)},
		{"seal-id-the-nil-uuid", with(own, "seal_id", nilID)},
		{"challenge-id-a-uuidv7", with(own, "challenge_id", v7ID)},
		{"challenge-id-in-upper-case", with(own, "challenge_id", strings.ToUpper(fcChallenge))},
		{"challenge-id-empty", with(own, "challenge_id", "")},
		{"sub-in-upper-case", with(own, "sub", strings.ToUpper(sub))},
		{"sub-without-hyphens", with(own, "sub", strings.ReplaceAll(sub, "-", ""))},
		{"sub-empty", with(own, "sub", "")},
		{"book-id-a-uuidv4", with(own, "book_id", fcOtherChallenge)},
		{"book-id-in-upper-case", with(own, "book_id", strings.ToUpper(fcBook))},
		{"book-id-of-another-variant", with(own, "book_id", "019b0c3d-4e5f-7061-c2a3-b4c5d6e7f801")},
		{"book-id-empty", with(own, "book_id", "")},
	}
	for _, r := range badBindings {
		b.refuse("mailie/feed-challenge-row/refuses/"+r.name, "mailie.feed_challenge_row", r.in, "binding")
	}

	// Sealing.
	header := []byte{'M', 'L', 1, 1, 1, 0, 1, 0}
	envelope := func(label string, pub []byte, m map[string]any, challenge []byte) []byte {
		aad := must[[]byte](t)(mailie.FeedChallengeAAD(binding(m)))
		info := must[[]byte](t)(mailie.FeedChallengeInfo(m["seal_id"].(string)))
		return fcSealAt(t, label, pub, info, aad[:len(aad)-seal.HeaderLen], header, challenge)
	}
	sealed := func(label, recipient string, pub []byte, m map[string]any, challenge []byte) []byte {
		e := envelope(label, pub, m, challenge)
		b.ok("mailie/feed-challenge-seal/"+label, "mailie.feed_challenge_seal",
			with(m, "recipient", recipient, "recipient_public_key_b64", std(pub), "challenge_b64", std(challenge), "ephemeral_private_key_b64", std(digest("feed challenge/ephemeral/"+label))),
			map[string]any{"sealed_b64": std(e)})
		return e
	}
	e1 := sealed("alice", "alice", alicePub, own, fcSecret)
	eBob := sealed("bob", "bob", bobPub, in(bobSeal, fcOtherChallenge, fcOtherSub, fcOtherBook), fcOtherSecret)
	sealIn := with(own, "recipient_public_key_b64", std(alicePub), "challenge_b64", std(fcSecret))
	for _, lo := range forge.LowOrder {
		b.refuse("mailie/feed-challenge-seal/refuses/low-order-recipient/"+lo.Name, "mailie.feed_challenge_seal", with(sealIn, "recipient_public_key_b64", std(lo.Point)), "invalid_key")
	}
	b.refuse("mailie/feed-challenge-seal/refuses/recipient-key-of-31-bytes", "mailie.feed_challenge_seal", with(sealIn, "recipient_public_key_b64", std(alicePub[:31])), "invalid_key")
	b.refuse("mailie/feed-challenge-seal/refuses/a-challenge-of-31-bytes", "mailie.feed_challenge_seal", with(sealIn, "challenge_b64", std(fcSecret[:31])), "binding")
	b.refuse("mailie/feed-challenge-seal/refuses/a-challenge-of-33-bytes", "mailie.feed_challenge_seal", with(sealIn, "challenge_b64", std(append(bytes.Clone(fcSecret), 0))), "binding")
	b.refuse("mailie/feed-challenge-seal/refuses/an-empty-challenge", "mailie.feed_challenge_seal", with(sealIn, "challenge_b64", ""), "binding")
	for _, r := range badBindings {
		b.refuse("mailie/feed-challenge-seal/refuses/"+r.name, "mailie.feed_challenge_seal", with(r.in, "recipient_public_key_b64", std(alicePub), "challenge_b64", std(fcSecret)), "binding")
	}

	// Opening.
	o1 := with(own, "key", "alice", "sealed_b64", std(e1))
	b.ok("mailie/feed-challenge-open/alice", "mailie.feed_challenge_open", o1, map[string]any{"challenge_b64": std(fcSecret)})
	b.ok("mailie/feed-challenge-open/bob", "mailie.feed_challenge_open",
		with(in(bobSeal, fcOtherChallenge, fcOtherSub, fcOtherBook), "key", "bob", "sealed_b64", std(eBob)), map[string]any{"challenge_b64": std(fcOtherSecret)})

	// Envelopes no caller of SealFeedChallenge makes, sealed to Alice's
	// public key by somebody who knows it.
	tenant := uuid.MustParse(aliceSeal)
	row := must[uuid.UUID](t)(mailie.FeedChallengeRow(binding(own)))
	prefix := func(kind mailie.Kind, tenant, row uuid.UUID) []byte { return seal.AAD(kind, tenant, row, nil) }
	ownInfo := func(epoch uint16) []byte { return seal.Info(mailie.KindFeedChallenge, tenant, epoch) }
	ownPrefix := prefix(mailie.KindFeedChallenge, tenant, row)
	epoch2 := fcSealAt(t, "epoch 2", alicePub, ownInfo(2), ownPrefix, []byte{'M', 'L', 1, 1, 1, 0, 2, 0}, fcSecret)
	epoch0 := fcSealAt(t, "epoch 0", alicePub, ownInfo(0), ownPrefix, []byte{'M', 'L', 1, 1, 1, 0, 0, 0}, fcSecret)
	reserved := fcSealAt(t, "reserved byte", alicePub, ownInfo(1), ownPrefix, []byte{'M', 'L', 1, 1, 1, 0, 1, 1}, fcSecret)
	short := fcSealAt(t, "31 bytes", alicePub, ownInfo(1), ownPrefix, header, fcSecret[:31])
	long := fcSealAt(t, "33 bytes", alicePub, ownInfo(1), ownPrefix, header, append(bytes.Clone(fcSecret), 0))
	// A real mailbox grant at epoch 1, and one sealed at the challenge's own
	// tenant and row, which only its kind tells from the challenge; then the
	// same the other way, a challenge at the grant's.
	grantRow := must[uuid.UUID](t)(mailie.GrantRow(namespace, aliceSeal, 1))
	ns := uuid.MustParse(namespace)
	grant := fcSealAt(t, "a grant", alicePub, seal.Info(mailie.KindMailboxGrant, ns, 1), prefix(mailie.KindMailboxGrant, ns, grantRow), header, mailbox1)
	grantHere := fcSealAt(t, "a grant at the challenge's row", alicePub, seal.Info(mailie.KindMailboxGrant, tenant, 1), prefix(mailie.KindMailboxGrant, tenant, row), header, fcSecret)
	challengeThere := fcSealAt(t, "a challenge at the grant's row", alicePub, seal.Info(mailie.KindFeedChallenge, ns, 1), prefix(mailie.KindFeedChallenge, ns, grantRow), header, mailbox1)
	// The kind is bound twice: in the info, and in the additional data.
	infoAlone := fcSealAt(t, "a challenge's info over a grant's data", alicePub, ownInfo(1), prefix(mailie.KindMailboxGrant, tenant, row), header, fcSecret)
	dataAlone := fcSealAt(t, "a grant's info over a challenge's data", alicePub, seal.Info(mailie.KindMailboxGrant, tenant, 1), ownPrefix, header, fcSecret)

	open := func(e []byte) map[string]any { return with(o1, "sealed_b64", std(e)) }
	for _, r := range []struct {
		name, code string
		in         map[string]any
	}{
		{"another-seal-id", "authentication", with(o1, "seal_id", bobSeal)},
		{"another-challenge", "authentication", with(o1, "challenge_id", fcOtherChallenge)},
		{"another-sub", "authentication", with(o1, "sub", fcOtherSub)},
		{"another-book", "authentication", with(o1, "book_id", fcOtherBook)},
		{"another-persons-key", "authentication", with(o1, "key", "bob")},
		{"bobs-challenge-as-alices", "authentication", open(eBob)},
		{"sealed-at-epoch-2", "authentication", open(epoch2)},
		{"sealed-at-epoch-0", "authentication", open(epoch0)},
		{"header-epoch-rewritten", "authentication", open(set(e1, 6, 2))},
		{"sealed-with-the-reserved-byte-set", "authentication", open(reserved)},
		{"reserved-byte-rewritten", "authentication", open(set(e1, 7, 1))},
		{"around-31-bytes", "authentication", open(short)},
		{"around-33-bytes", "authentication", open(long)},
		{"a-mailbox-grant", "authentication", open(grant)},
		{"a-mailbox-grant-at-the-challenges-row", "authentication", open(grantHere)},
		{"a-challenges-info-over-a-grants-data", "authentication", open(infoAlone)},
		{"a-grants-info-over-a-challenges-data", "authentication", open(dataAlone)},
		{"flipped-encapsulated-key", "authentication", open(flip(e1, 10))},
		{"flipped-ciphertext", "authentication", open(flip(e1, 50))},
		{"flipped-tag", "authentication", open(flip(e1, 87))},
		{"truncated-to-87-bytes", "authentication", open(e1[:87])},
		{"extended-to-89-bytes", "authentication", open(append(bytes.Clone(e1), 0))},
		{"truncated-to-55-bytes", "short", open(e1[:55])},
		{"truncated-to-7-bytes", "short", open(e1[:7])},
		{"empty", "short", open(nil)},
		{"wappies-magic", "magic", open(set(set(e1, 0, 'W'), 1, 'S'))},
		{"version-2", "version", open(set(e1, 2, 2))},
		{"suite-2", "suite", open(set(e1, 3, 2))},
		{"batch-mode", "mode", open(set(e1, 4, 2))},
		{"mode-3", "mode", open(set(e1, 4, 3))},
	} {
		b.refuse("mailie/feed-challenge-open/refuses/"+r.name, "mailie.feed_challenge_open", r.in, r.code)
	}
	for _, lo := range forge.LowOrder {
		aad := append(bytes.Clone(ownPrefix), header...)
		forged := append(append(bytes.Clone(header), lo.Point...), forge.Seal(make([]byte, 32), lo.Point, alicePub, ownInfo(1), aad, fcSecret)...)
		b.refuse("mailie/feed-challenge-open/refuses/low-order-encapsulated-key/"+lo.Name, "mailie.feed_challenge_open", open(forged), "authentication")
	}
	for _, r := range badBindings {
		b.refuse("mailie/feed-challenge-open/refuses/"+r.name, "mailie.feed_challenge_open", with(r.in, "key", "alice", "sealed_b64", std(e1)), "binding")
	}
	// The reverse: what opens as a grant, and that no challenge does.
	grantIn := func(ns string, g []byte) map[string]any {
		return map[string]any{"key": "alice", "namespace": ns, "seal_id": aliceSeal, "epoch": 1, "mailbox_public_key_b64": std(m1Pub), "grant_b64": std(g)}
	}
	b.ok("mailie/feed-challenge/the-grant-opens-as-a-grant", "mailie.grant_open", grantIn(namespace, grant), map[string]any{"mailbox_key_b64": std(mailbox1)})
	b.refuse("mailie/feed-challenge/refuses/a-challenge-as-a-grant", "mailie.grant_open", grantIn(namespace, e1), "authentication")
	b.refuse("mailie/feed-challenge/refuses/a-challenge-at-the-grants-row-as-a-grant", "mailie.grant_open", grantIn(namespace, challengeThere), "authentication")

	// The shape, which does not say which of the two an envelope is.
	shapeIn := func(e []byte) map[string]any { return map[string]any{"sealed_b64": std(e)} }
	b.ok("mailie/feed-challenge-shape/a-challenge", "mailie.feed_challenge_shape", shapeIn(e1), accepted)
	b.ok("mailie/feed-challenge-shape/a-grant-at-epoch-1-has-it-too", "mailie.feed_challenge_shape", shapeIn(grant), accepted)
	b.ok("mailie/feed-challenge-shape/a-challenge-has-the-shape-of-a-grant-at-epoch-1", "mailie.grant_shape", map[string]any{"grant_b64": std(e1), "epoch": 1}, accepted)
	b.refuse("mailie/feed-challenge-shape/refuses/a-challenge-as-a-grant-at-epoch-2", "mailie.grant_shape", map[string]any{"grant_b64": std(e1), "epoch": 2}, "shape")
	for _, r := range []struct {
		name string
		e    []byte
	}{
		{"87-bytes", e1[:87]}, {"89-bytes", append(bytes.Clone(e1), 0)}, {"empty", nil},
		{"wappies-magic", set(set(e1, 0, 'W'), 1, 'S')}, {"version-2", set(e1, 2, 2)}, {"suite-2", set(e1, 3, 2)},
		{"batch-mode", set(e1, 4, 2)}, {"epoch-0", epoch0}, {"epoch-2", epoch2}, {"epoch-256", set(set(e1, 5, 1), 6, 0)}, {"reserved-byte-set", reserved},
	} {
		b.refuse("mailie/feed-challenge-shape/refuses/"+r.name, "mailie.feed_challenge_shape", shapeIn(r.e), "shape")
	}

	return &ksFile{
		Format: ksFormat, Module: "mailie.feed_challenge", Profile: "mailie",
		GeneratedBy: ksGeneratedBy{
			Lang: "go", Source: "github.com/thehappieco/kit v0.14.0 profiles/mailie", Toolchain: "any: nothing in the file is random",
			Randomness: "none: every key, id, challenge and ephemeral key is SHA-256 of a fixed label or a constant",
			Generator:  "profiles/mailie/feedchallenge_vectors_test.go",
		},
		Note: "The feed challenge (SPEC Appendix D): the 32 bytes Mailie's server seals to the account key it pinned for a person before it takes the feed key of their address book. " +
			"Each mailie.feed_challenge_seal records its ephemeral key, so the seal replays byte for byte. The refusals open other bindings, epochs, kinds and plaintexts, some sealed by somebody who only knows the public key. " +
			"A mailbox grant at epoch 1 and a feed challenge have one shape: each shape check takes the other's envelope, so the shape never says which of the two an envelope is.",
		Keys: keys, Cases: b.cases,
	}
}

func fcLoad(t testing.TB) ([]byte, *ksFile) {
	t.Helper()
	data, err := fs.ReadFile(vectors.FS, fcDir+"/"+fcFile)
	if err != nil {
		t.Fatal(err)
	}
	return data, ksDecode(t, fcFile, data)
}

func TestFeedChallengeVectors(t *testing.T) {
	_, f := fcLoad(t)
	if f.Module != "mailie.feed_challenge" || len(f.Cases) == 0 {
		t.Fatalf("module %q, %d cases", f.Module, len(f.Cases))
	}
	for _, c := range f.Cases {
		t.Run(c.ID, func(t *testing.T) { ksRun(t, fcFile, f, c) })
	}
}

// TestTheBuiltFeedChallengeCasesHold runs the cases as the generator builds
// them, so a rule is tried before the file that pins it is written.
func TestTheBuiltFeedChallengeCasesHold(t *testing.T) {
	f := ksDecode(t, fcFile, ksEncode(t, buildFeedChallenge(t)))
	for _, c := range f.Cases {
		t.Run(c.ID, func(t *testing.T) { ksRun(t, fcFile, f, c) })
	}
}

func TestTheKitWritesTheFeedChallengeVectorsAgain(t *testing.T) {
	frozen, err := fs.ReadFile(vectors.FS, fcDir+"/"+fcFile)
	if err != nil {
		t.Fatal(err)
	}
	if got := ksEncode(t, buildFeedChallenge(t)); !bytes.Equal(got, frozen) {
		t.Errorf("%s/%s: this package writes other bytes: a frozen file never changes, so the package regressed", fcDir, fcFile)
	}
}

// TestWriteTheFeedChallengeVectors writes the file into the directory
// KIT_MAILIE_OUT names, unless it is there: a frozen file never changes, so a
// new case goes into a new file. Without the variable it does nothing.
// KIT_MAILIE_OUT=vectors/mailie/golden, from the repository's root, adds it;
// make manifest then records it.
func TestWriteTheFeedChallengeVectors(t *testing.T) {
	out := os.Getenv("KIT_MAILIE_OUT")
	if out == "" {
		t.Skip("KIT_MAILIE_OUT is not set")
	}
	if !filepath.IsAbs(out) {
		out = filepath.Join("..", "..", out)
	}
	path := filepath.Join(out, fcFile)
	if _, err := os.Stat(path); err == nil {
		t.Logf("kept %s", path)
		return
	}
	data := ksEncode(t, buildFeedChallenge(t))
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote %s (%d bytes)", path, len(data))
}

// ---------------------------------------------------------------------------
// Running a case
// ---------------------------------------------------------------------------

func fcBinding(a args) mailie.FeedChallengeBinding {
	return mailie.FeedChallengeBinding{SealID: a.str("seal_id"), ChallengeID: a.str("challenge_id"), Sub: a.str("sub"), BookID: a.str("book_id")}
}

// fcDispatch runs the feed challenge's ops; ok is false for any other.
func fcDispatch(a args, op string) (out map[string]any, ok bool, err error) {
	switch op {
	case "mailie.feed_challenge_row":
		row, err := mailie.FeedChallengeRow(fcBinding(a))
		return map[string]any{"row": row.String()}, true, err
	case "mailie.feed_challenge_info":
		info, err := mailie.FeedChallengeInfo(a.str("seal_id"))
		return map[string]any{"info_b64": std(info), "info": string(info)}, true, err
	case "mailie.feed_challenge_aad":
		aad, err := mailie.FeedChallengeAAD(fcBinding(a))
		return map[string]any{"aad_b64": std(aad)}, true, err
	case "mailie.feed_challenge_seal":
		out, err := feedChallengeSeal(a)
		return out, true, err
	case "mailie.feed_challenge_open":
		challenge, err := mailie.OpenFeedChallenge(a.privateKey("key"), fcBinding(a), a.b64("sealed_b64"))
		if err != nil && challenge != nil {
			a.t.Fatalf("%s: a refusal returned a challenge", a.id)
		}
		return map[string]any{"challenge_b64": std(challenge)}, true, err
	case "mailie.feed_challenge_shape":
		return accepted, true, mailie.CheckFeedChallengeShape(a.b64("sealed_b64"))
	}
	return nil, false, nil
}

// feedChallengeSeal seals the case's challenge under its recorded ephemeral
// key, and a fresh one, and opens both; a refusal records no key and is asked
// of SealFeedChallenge.
func feedChallengeSeal(a args) (map[string]any, error) {
	pub, b, challenge := a.b64("recipient_public_key_b64"), fcBinding(a), a.b64("challenge_b64")
	fresh, err := mailie.SealFeedChallenge(pub, b, challenge)
	if err != nil {
		if fresh != nil {
			a.t.Fatalf("%s: a refusal returned an envelope", a.id)
		}
		return nil, err
	}
	aad, err := mailie.FeedChallengeAAD(b)
	if err != nil {
		return nil, err
	}
	info, err := mailie.FeedChallengeInfo(b.SealID)
	if err != nil {
		return nil, err
	}
	sealed, err := forge.SealBase(pub, a.b64("ephemeral_private_key_b64"), info, aad, challenge)
	if err != nil {
		return nil, err
	}
	recorded := append(bytes.Clone(aad[len(aad)-seal.HeaderLen:]), sealed...)
	priv := a.privateKey("recipient")
	for _, e := range [][]byte{recorded, fresh} {
		if err := mailie.CheckFeedChallengeShape(e); err != nil {
			return nil, err
		}
		back, err := mailie.OpenFeedChallenge(priv, b, e)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(back, challenge) {
			return nil, errors.New("the envelope opens to another challenge")
		}
	}
	return map[string]any{"sealed_b64": std(recorded)}, nil
}

// ---------------------------------------------------------------------------
// What the vectors do not say
// ---------------------------------------------------------------------------

// SPEC Appendix D writes the envelope out: 0x4d 0x4c 0x01 0x01 0x01 0x0001
// 0x00, and the additional data around the kind 0x10. Spelled here by hand,
// apart from the package's own helpers.
func TestAFeedChallengesBytesAreAppendixDs(t *testing.T) {
	b := mailie.FeedChallengeBinding{SealID: aliceSeal, ChallengeID: fcChallenge, Sub: sub, BookID: fcBook}
	raw := func(ids ...string) []byte {
		var out []byte
		for _, id := range ids {
			out = append(out, unhex(strings.ReplaceAll(id, "-", ""))...)
		}
		return out
	}
	row := uuid.NewSHA1(uuid.MustParse(aliceSeal), raw(fcChallenge, sub, fcBook))
	header := []byte{0x4d, 0x4c, 0x01, 0x01, 0x01, 0x00, 0x01, 0x00}
	want := append([]byte("mlv1\x10"), raw(aliceSeal)...)
	want = append(append(want, row[:]...), header...)
	if aad, err := mailie.FeedChallengeAAD(b); err != nil || !bytes.Equal(aad, want) || len(aad) != 45 {
		t.Fatalf("the additional data is %x (%v)", aad, err)
	}
	if info, err := mailie.FeedChallengeInfo(aliceSeal); err != nil || string(info) != fmt.Sprintf("mlv1/feed_challenge/%s/1", aliceSeal) {
		t.Fatalf("the info is %q (%v)", info, err)
	}
	if mailie.FeedChallengeLen != 88 || mailie.FeedChallengeEpoch != 1 || mailie.KindFeedChallenge != 0x10 {
		t.Fatal("a constant moved")
	}
	e, err := mailie.SealFeedChallenge(public(t, aliceKey), b, fcSecret)
	if err != nil || len(e) != 88 || !bytes.Equal(e[:8], header) {
		t.Fatalf("an envelope of %d bytes (%v)", len(e), err)
	}
	again, err := mailie.SealFeedChallenge(public(t, aliceKey), b, fcSecret)
	if err != nil || bytes.Equal(again, e) {
		t.Fatalf("two seals share an ephemeral key (%v)", err)
	}
}

func TestAFeedChallengeIsNeverOpenedWithoutAKey(t *testing.T) {
	b := mailie.FeedChallengeBinding{SealID: aliceSeal, ChallengeID: fcChallenge, Sub: sub, BookID: fcBook}
	if c, err := mailie.OpenFeedChallenge(hpke.PrivateKey{}, b, make([]byte, 88)); !errors.Is(err, seal.ErrInvalidKey) || c != nil {
		t.Fatalf("%v", err)
	}
}
