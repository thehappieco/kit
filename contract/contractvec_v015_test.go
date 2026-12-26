package contract_test

// The kit's generator of the files of kit v0.15.0 (SPEC section 11.25), from
// the platform's design of a ticketed act (platform commit 1d335636,
// docs/design/2026-12-25/everything-in-the-console.md, section 5): tickets,
// the redeem, id.'s statement, what goes between the console's page and an
// app, and a section's ticket_acts. Every case states the outcome the design
// asks of it, and the generator fails rather than write a case whose outcome
// the code does not give.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thehappieco/kit/contract"
	"github.com/thehappieco/kit/jose"
	"github.com/thehappieco/kit/vectors"
)

const (
	vecIssuer    = "https://id.example.test"
	vecMailieAud = "mailie-app"
	vecLink      = "lnk_9c2e"
	vecJTI       = "AAECAwQFBgcICQoLDA0ODw"
	// vecTicketTeam is the workspace of these files, made up as every id in
	// them.
	vecTicketTeam = "0199c0de-0000-7000-8000-00000000000a"
)

func formatTicket(secret [32]byte) string {
	return contract.TicketPrefix + base64.RawURLEncoding.EncodeToString(secret[:])
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// ---------------------------------------------------------------------------
// tickets.json
// ---------------------------------------------------------------------------

// Tickets is tickets.json.
type Tickets struct {
	Format      string          `json:"format"`
	Version     int             `json:"version"`
	Kind        string          `json:"kind"`
	Description string          `json:"description"`
	Label       string          `json:"label"`
	Tickets     []TicketCase    `json:"tickets"`
	Refused     []RefusedTicket `json:"refused"`
}

// TicketCase is one ticket, its bytes and its hash.
type TicketCase struct {
	Name      string `json:"name"`
	Ticket    string `json:"ticket"`
	SecretHex string `json:"secret_hex"`
	Hash      string `json:"hash"`
}

// RefusedTicket is a text that is no ticket.
type RefusedTicket struct {
	Name   string `json:"name"`
	Ticket string `json:"ticket"`
}

func ticketsFile() (any, error) {
	out := Tickets{
		Format: Format, Version: 1, Kind: "tickets", Label: contract.TicketHashLabel,
		Description: "Tickets (SPEC section 11.25): thc_tk_ and 43 characters of [A-Za-z0-9_-], the one unpadded base64url spelling of 32 bytes, 50 ASCII bytes in all. tickets: valid ones, their bytes and their hash, the lowercase hex SHA-256 of the label, one zero byte and the 32 bytes, never the 43 characters (contract.ParseTicket, contract.TicketHash). refused: texts that are none; one refusal for all of them.",
	}
	var ones [32]byte
	for i := range ones {
		ones[i] = 0xff
	}
	for _, c := range []struct {
		name   string
		secret [32]byte
	}{
		{"a ticket", vecSecret()},
		{"32 zero bytes", [32]byte{}},
		{"32 0xff bytes, all underscores and a last 8", ones},
		{"bytes drawn from a hash", sha256.Sum256([]byte("thehappie-ticket/v1/vector-ticket"))},
	} {
		out.Tickets = append(out.Tickets, TicketCase{Name: c.name, Ticket: formatTicket(c.secret), SecretHex: hex.EncodeToString(c.secret[:]), Hash: contract.TicketHash(c.secret)})
	}
	good := formatTicket(vecSecret())
	secret := good[len(contract.TicketPrefix):]
	for _, c := range []struct{ name, text string }{
		{"empty", ""},
		{"the prefix alone", contract.TicketPrefix},
		{"49 characters", good[:49]},
		{"51 characters", good + "A"},
		{"a leading space", " " + good},
		{"a trailing space", good + " "},
		{"a trailing newline", good + "\n"},
		{"a newline in place of a character", good[:20] + "\n" + good[21:]},
		{"a carriage return in place of the last character", good[:49] + "\r"},
		{"a zero-width space in place of three characters, 50 bytes", good[:20] + "\u200b" + good[23:]},
		{"THC_TK_ in capitals", "THC_TK_" + secret},
		{"thc-tk- with dashes", "thc-tk-" + secret},
		{"no prefix", secret},
		{"= padding", good[:49] + "="},
		{"a + in the secret, the standard alphabet", contract.TicketPrefix + "+" + secret[1:]},
		{"a / in the secret, the standard alphabet", contract.TicketPrefix + "/" + secret[1:]},
		{"a percent-escaped underscore, 50 characters", contract.TicketPrefix + "%5F" + secret[3:]},
		{"a second spelling of the same bytes, its last character's spare bits set", notCanonical(good)},
		{"a ticket twice", good + good},
		{"an API token", formatToken(vecSelector, vecSecret())},
		{"an API token cut to 50 characters", formatToken(vecSelector, vecSecret())[:50]},
		{"the ticket's hash", contract.TicketHash(vecSecret())},
	} {
		if _, err := contract.ParseTicket(c.text); !errors.Is(err, contract.ErrTicket) {
			return nil, fmt.Errorf("contractvec: %q is read as a ticket", c.name)
		}
		out.Refused = append(out.Refused, RefusedTicket{Name: c.name, Ticket: c.text})
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// wire-tickets.json
// ---------------------------------------------------------------------------

// WireTickets is wire-tickets.json.
type WireTickets struct {
	Format      string       `json:"format"`
	Version     int          `json:"version"`
	Kind        string       `json:"kind"`
	Description string       `json:"description"`
	Redeems     []RedeemCase `json:"redeems"`
	Answers     []WireCase   `json:"answers"`
}

// RedeemCase is a redeem's body, from app.
type RedeemCase struct {
	Name  string          `json:"name"`
	App   string          `json:"app"`
	Value json.RawMessage `json:"value"`
	Valid bool            `json:"valid"`
}

func redeemValid(app string, raw []byte) bool {
	var r contract.TicketRedeem
	return json.Unmarshal(raw, &r) == nil && r.ValidateFor(app) == nil
}

func ticketAnswerValid(raw []byte) bool {
	var a contract.TicketAnswer
	return json.Unmarshal(raw, &a) == nil && a.Validate() == nil
}

func vecRedeem(act string, item *string) contract.TicketRedeem {
	return contract.TicketRedeem{Ticket: formatTicket(vecSecret()), Act: act, WorkspaceID: vecTicketTeam, ItemID: item}
}

func vecTicketAnswer(app, act string, item *string) contract.TicketAnswer {
	return contract.TicketAnswer{V: contract.TicketAnswerV, Type: contract.TicketAnswerType, App: app, Act: act, WorkspaceID: vecTicketTeam, ItemID: item,
		Sub: vecSub, Generation: vecGeneration, DocVersion: 7, Statement: "eyJ.e30.AA"}
}

// itemOf is an item for act, nil where it names none.
func itemOf(act contract.TicketAct) *string {
	switch {
	case !act.Item:
		return nil
	case act.Name == contract.TicketMailboxLinkFinish:
		return ptr(vecLink)
	}
	return ptr(vecMailbox)
}

func wireTickets() (any, error) {
	out := WireTickets{
		Format: Format, Version: 1, Kind: "wire-tickets",
		Description: "The redeem of a ticket (SPEC section 11.25). redeems: bodies of POST /contract/v1/tickets/redeem that app signs, valid when the platform takes them: read strictly (one object, no member twice or unknown, every name exactly as written, every member present, null only for item_id), a ticket, an act of app's, a workspace, and an item exactly where the act names one. answers: the platform's answers as an app reads them: a member it does not know ignored, every member present and exactly named, and an unknown v, type or act refused. Their statement is not judged here (signin-statements.json).",
	}
	add := func(name, app string, raw json.RawMessage, valid bool) error {
		if redeemValid(app, raw) != valid {
			return fmt.Errorf("contractvec: redeem %q: valid should be %v", name, valid)
		}
		out.Redeems = append(out.Redeems, RedeemCase{Name: name, App: app, Value: raw, Valid: valid})
		return nil
	}
	answer := func(name string, raw json.RawMessage, valid bool) error {
		if ticketAnswerValid(raw) != valid {
			return fmt.Errorf("contractvec: answer %q: valid should be %v", name, valid)
		}
		out.Answers = append(out.Answers, WireCase{Name: name, Value: raw, Valid: valid})
		return nil
	}
	var errs []error
	for _, act := range contract.TicketActs("mailie") {
		errs = append(errs, add(act.Name, "mailie", mustRaw(vecRedeem(act.Name, itemOf(act))), true),
			answer(act.Name, mustRaw(vecTicketAnswer("mailie", act.Name, itemOf(act))), true))
		// The act with an item it does not name, or without the one it does.
		other := itemOf(act)
		if other == nil {
			other = ptr(vecMailbox)
		} else {
			other = nil
		}
		errs = append(errs, add(act.Name+": an item exactly where it names one", "mailie", mustRaw(vecRedeem(act.Name, other)), false),
			answer(act.Name+": an item exactly where it names one", mustRaw(vecTicketAnswer("mailie", act.Name, other)), false))
	}
	redeem, password := mustRaw(vecRedeem(contract.TicketMailboxAdd, nil)), mustRaw(vecRedeem(contract.TicketMailboxPassword, ptr(vecMailbox)))
	ticket := formatTicket(vecSecret())
	for _, c := range []struct {
		name, app string
		raw       json.RawMessage
		valid     bool
	}{
		{"the reference app", contract.ReferenceApp, redeem, true},
		{"an item id of 64 characters", "mailie", edit(password, vecMailbox, strings.Repeat("a", 64)), true},
		{"another app's act, from wappie", "wappie", redeem, false},
		{"another app", "otherapp", redeem, false},
		{"an act nobody has", "mailie", edit(redeem, "mailbox.add", "mailbox.nothing"), false},
		{"an act in capitals", "mailie", edit(redeem, "mailbox.add", "Mailbox.add"), false},
		{"an act of the numbers' release", "mailie", edit(redeem, "mailbox.add", "number.add"), false},
		{"a ticket of 49 characters", "mailie", edit(redeem, ticket, ticket[:49]), false},
		{"a ticket's second spelling", "mailie", edit(redeem, ticket, notCanonical(ticket)), false},
		{"an API token for the ticket", "mailie", edit(redeem, ticket, formatToken(vecSelector, vecSecret())), false},
		{"a workspace in capitals", "mailie", edit(redeem, vecTicketTeam, strings.ToUpper(vecTicketTeam)), false},
		{"a workspace that is no UUID", "mailie", edit(redeem, vecTicketTeam, "team"), false},
		{"an item id of 65 characters", "mailie", edit(password, vecMailbox, strings.Repeat("a", 65)), false},
		{"an item id with a slash", "mailie", edit(password, vecMailbox, "acc/7"), false},
		{"an empty item id", "mailie", edit(password, `"`+vecMailbox+`"`, `""`), false},
		{"no item_id", "mailie", edit(redeem, `,"item_id":null`, ""), false},
		{"no ticket", "mailie", edit(redeem, `"ticket":"`+ticket+`",`, ""), false},
		{"ticket null", "mailie", edit(redeem, `"`+ticket+`"`, "null"), false},
		{"act null", "mailie", edit(redeem, `"mailbox.add"`, "null"), false},
		{"a member the platform does not know", "mailie", edit(redeem, `{"ticket"`, `{"sub":"`+vecSub+`","ticket"`), false},
		{"act twice", "mailie", edit(redeem, `"act":"mailbox.add"`, `"act":"mailbox.password","act":"mailbox.add"`), false},
		{"Act for act", "mailie", edit(redeem, `"act":`, `"Act":`), false},
		{"item_id a number", "mailie", edit(redeem, `"item_id":null`, `"item_id":7`), false},
		{"a list", "mailie", json.RawMessage("[" + string(redeem) + "]"), false},
		{"null", "mailie", json.RawMessage("null"), false},
	} {
		errs = append(errs, add(c.name, c.app, c.raw, c.valid))
	}
	good := mustRaw(vecTicketAnswer("mailie", contract.TicketMailboxAdd, nil))
	for _, c := range []struct {
		name  string
		raw   json.RawMessage
		valid bool
	}{
		{"the reference app's", mustRaw(vecTicketAnswer(contract.ReferenceApp, contract.TicketMailboxAdd, nil)), true},
		{"a member the app does not know, ignored", edit(good, `"v":1`, `"v":1,"role":"owner"`), true},
		{"a code the app does not know, ignored", edit(good, `"v":1`, `"v":1,"code":"x"`), true},
		{"a statement of 1024 characters", edit(good, "eyJ.e30.AA", strings.Repeat("a", 1024)), true},
		{"a statement of 1025 characters", edit(good, "eyJ.e30.AA", strings.Repeat("a", 1025)), false},
		{"an empty statement", edit(good, "eyJ.e30.AA", ""), false},
		{"v 2", edit(good, `"v":1`, `"v":2`), false},
		{"another type", edit(good, `"type":"ticket"`, `"type":"account"`), false},
		{"an act the app does not know", edit(good, "mailbox.add", "mailbox.nothing"), false},
		{"another app's act, from wappie", edit(good, `"app":"mailie"`, `"app":"wappie"`), false},
		{"doc_version 0", edit(good, `"doc_version":7`, `"doc_version":0`), false},
		{"doc_version past 2^53-1", edit(good, `"doc_version":7`, `"doc_version":9007199254740992`), false},
		{"doc_version 7.0", edit(good, `"doc_version":7`, `"doc_version":7.0`), false},
		{"a sub that is no UUID", edit(good, vecSub, "ana"), false},
		{"a generation in capitals", edit(good, vecGeneration, strings.ToUpper(vecGeneration)), false},
		{"sub null", edit(good, `"`+vecSub+`"`, "null"), false},
		{"no item_id", edit(good, `,"item_id":null`, ""), false},
		{"no statement", edit(good, `,"statement":"eyJ.e30.AA"`, ""), false},
		{"no app", edit(good, `"app":"mailie",`, ""), false},
		{"Sub for sub", edit(good, `"sub":`, `"Sub":`), false},
		{"a list", json.RawMessage("[" + string(good) + "]"), false},
	} {
		errs = append(errs, answer(c.name, c.raw, c.valid))
	}
	return out, errors.Join(errs...)
}

// ---------------------------------------------------------------------------
// signin-statements.json
// ---------------------------------------------------------------------------

// SignInStatements is signin-statements.json.
type SignInStatements struct {
	Format      string          `json:"format"`
	Version     int             `json:"version"`
	Kind        string          `json:"kind"`
	Description string          `json:"description"`
	Type        string          `json:"type"`
	KeySet      jose.JWKS       `json:"key_set"`
	Issuer      string          `json:"issuer"`
	Audience    string          `json:"audience"`
	Sub         string          `json:"sub"`
	Ticket      string          `json:"ticket"`
	TicketHash  string          `json:"ticket_hash"`
	Statements  []StatementCase `json:"statements"`
}

// StatementCase is a statement as an app checks it at now, in Unix seconds.
// Result is ok, or what refuses it: malformed, header, unknown_key,
// signature or claim.
type StatementCase struct {
	Name      string `json:"name"`
	Statement string `json:"statement"`
	Now       int64  `json:"now"`
	Result    string `json:"result"`
}

// vecSigningKey is id.'s made-up signing key n: the P-256 scalar
// SHA-256("thehappie-ticket/v1/vector-signing-key-<n>").
func vecSigningKey(n int) *jose.Key {
	d := sha256.Sum256([]byte(fmt.Sprintf("thehappie-ticket/v1/vector-signing-key-%d", n)))
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d[:])
	if err != nil {
		panic(err)
	}
	return &jose.Key{ID: jose.Thumbprint(&priv.PublicKey), Private: priv}
}

func readStatement(f *SignInStatements, c StatementCase) string {
	raw, err := json.Marshal(f.KeySet)
	if err != nil {
		return err.Error()
	}
	keys := jose.NewKeyCache(func(context.Context) (*jose.KeySet, error) { return jose.ParseKeySet(raw) }, nil)
	want := contract.SignInCheck{Issuer: f.Issuer, Audience: f.Audience, Sub: f.Sub, TicketHash: f.TicketHash}
	s, err := contract.ReadSignInStatement(context.Background(), keys, c.Statement, want, time.Unix(c.Now, 0))
	switch {
	case err == nil && s.Sub == f.Sub:
		return "ok"
	case s != (contract.SignInStatement{}):
		return "a claim beside a refusal"
	case errors.Is(err, contract.ErrSignInStatement):
		return "claim"
	case errors.Is(err, jose.ErrMalformed):
		return "malformed"
	case errors.Is(err, jose.ErrHeader):
		return "header"
	case errors.Is(err, jose.ErrUnknownKey):
		return "unknown_key"
	case errors.Is(err, jose.ErrSignature):
		return "signature"
	}
	return fmt.Sprint(err)
}

func signInStatements() (any, error) {
	one, two, stranger := vecSigningKey(1), vecSigningKey(2), vecSigningKey(3)
	out := &SignInStatements{
		Format: Format, Version: 1, Kind: "signin-statements",
		Description: "id.'s statement of a person's sign-in (SPEC section 11.25), as an app that holds ticket, whose hash is ticket_hash, and got sub in the redeem's answer checks it at now against the key set (contract.ReadSignInStatement). result: ok; malformed, header, unknown_key or signature, package jose's refusals, in that order; or claim, the signature holding. The keys are made up. An ECDSA signature is random, so the ones here were made once and are kept: nothing signs them again.",
		Type:        contract.SignInStatementType, KeySet: jose.JWKS{Keys: []jose.JWK{one.Public().JWK(), two.Public().JWK()}},
		Issuer: vecIssuer, Audience: vecMailieAud, Sub: vecSub, Ticket: formatTicket(vecSecret()), TicketHash: contract.TicketHash(vecSecret()),
	}
	// The signatures made when a case was first written.
	kept := map[string]string{}
	if raw, err := fs.ReadFile(vectors.FS, dir+"/signin-statements.json"); err == nil {
		var old SignInStatements
		if err := json.Unmarshal(raw, &old); err != nil {
			return nil, err
		}
		for _, c := range old.Statements {
			if i := strings.LastIndexByte(c.Statement, '.'); i >= 0 {
				kept[c.Name+"\n"+c.Statement[:i]] = c.Statement[i+1:]
			}
		}
	} else if os.Getenv("KIT_CONTRACT_OUT") == "" {
		return nil, err
	}
	// sign is header.payload with the signature kept for the case, checked
	// again, or, for a new file, one made now.
	sign := func(name, head, payload string, k *jose.Key) (string, error) {
		input := b64([]byte(head)) + "." + b64([]byte(payload))
		digest := sha256.Sum256([]byte(input))
		sig, err := base64.RawURLEncoding.DecodeString(kept[name+"\n"+input])
		if err != nil || len(sig) != 64 {
			if os.Getenv("KIT_CONTRACT_OUT") == "" {
				return "", fmt.Errorf("contractvec: statement %q has no signature kept", name)
			}
			r, s, err := ecdsa.Sign(rand.Reader, k.Private, digest[:])
			if err != nil {
				return "", err
			}
			sig = make([]byte, 64)
			r.FillBytes(sig[:32])
			s.FillBytes(sig[32:])
		}
		if !ecdsa.Verify(&k.Private.PublicKey, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			return "", fmt.Errorf("contractvec: statement %q: the signature kept does not hold", name)
		}
		return input + "." + b64(sig), nil
	}
	now := Now.Unix()
	claims := string(mustRaw(contract.SignInStatement{Iss: vecIssuer, Aud: vecMailieAud, Sub: vecSub, AuthTime: now - 300,
		TicketHash: out.TicketHash, Iat: now, Exp: now + 60, JTI: vecJTI}))
	c := func(old, new string) string { return string(edit(json.RawMessage(claims), old, new)) }
	// since is the claims signed d seconds from now.
	since := func(d int64) string {
		return string(edit(json.RawMessage(c(fmt.Sprintf(`"iat":%d`, now), fmt.Sprintf(`"iat":%d`, now+d))), fmt.Sprintf(`"exp":%d`, now+60), fmt.Sprintf(`"exp":%d`, now+d+60)))
	}
	head := func(k *jose.Key, typ string) string {
		return `{"alg":"ES256","kid":"` + k.ID + `","typ":"` + typ + `"}`
	}
	h := head(one, contract.SignInStatementType)
	idToken := fmt.Sprintf(`{"iss":%q,"sub":%q,"aud":%q,"exp":%d,"iat":%d,"auth_time":%d,"nonce":"n"}`, vecIssuer, vecSub, vecMailieAud, now+300, now, now-300)
	jwk := string(mustRaw(stranger.Public().JWK()))
	for _, s := range []struct {
		name, head, payload string
		key                 *jose.Key
		result              string
	}{
		{"a statement", h, claims, one, "ok"},
		{"under the set's other key", head(two, contract.SignInStatementType), claims, two, "ok"},
		{"a sign-in a year ago: the act judges it", h, c(fmt.Sprintf(`"auth_time":%d`, now-300), fmt.Sprintf(`"auth_time":%d`, now-365*86400)), one, "ok"},
		{"auth_time equal to iat", h, c(fmt.Sprintf(`"auth_time":%d`, now-300), fmt.Sprintf(`"auth_time":%d`, now)), one, "ok"},
		{"signed 60 s ago, at its exp", h, since(-60), one, "ok"},
		{"signed 60 s ahead", h, since(60), one, "ok"},
		{"its members in another order, with spaces", ` {"typ":"thehappie-signin+jwt", "kid":"` + one.ID + `", "alg":"ES256"}`,
			fmt.Sprintf(`{ "jti":%q, "exp":%d, "iat":%d, "ticket_hash":%q, "auth_time":%d, "sub":%q, "aud":%q, "iss":%q }`, vecJTI, now+60, now, out.TicketHash, now-300, vecSub, vecMailieAud, vecIssuer), one, "ok"},

		{"an ID token", head(one, jose.TypeJWT), idToken, one, "header"},
		{"the claims under an ID token's type", head(one, jose.TypeJWT), claims, one, "header"},
		{"its type in capitals", head(one, "thehappie-signin+JWT"), claims, one, "header"},
		{"no type", `{"alg":"ES256","kid":"` + one.ID + `"}`, claims, one, "header"},
		{"alg none", `{"alg":"none","kid":"` + one.ID + `","typ":"thehappie-signin+jwt"}`, claims, one, "header"},
		{"a key of its own in the header", `{"alg":"ES256","jwk":` + jwk + `,"kid":"` + one.ID + `","typ":"thehappie-signin+jwt"}`, claims, one, "header"},
		{"typ twice", `{"alg":"ES256","kid":"` + one.ID + `","typ":"JWT","typ":"thehappie-signin+jwt"}`, claims, one, "header"},
		{"a key id. does not publish", head(stranger, contract.SignInStatementType), claims, stranger, "unknown_key"},
		{"the set's key named, another's signature", h, claims, stranger, "signature"},
		{"the set's first key named, its second's signature", h, claims, two, "signature"},

		{"another issuer", h, c(vecIssuer, "https://id.example.com"), one, "claim"},
		{"the issuer with a slash after it", h, c(vecIssuer, vecIssuer+"/"), one, "claim"},
		{"another app's audience", h, c(vecMailieAud, "wappie-app"), one, "claim"},
		{"the app's id for its audience", h, c(vecMailieAud, "mailie"), one, "claim"},
		{"a list for its audience", h, c(`"`+vecMailieAud+`"`, `["`+vecMailieAud+`"]`), one, "claim"},
		{"another person", h, c(vecSub, vecOther), one, "claim"},
		{"the person in capitals", h, c(vecSub, strings.ToUpper(vecSub)), one, "claim"},
		{"another ticket's hash", h, c(out.TicketHash, contract.TicketHash([32]byte{})), one, "claim"},
		{"the ticket's hash in capitals", h, c(out.TicketHash, strings.ToUpper(out.TicketHash)), one, "claim"},
		{"the ticket for its hash", h, c(out.TicketHash, out.Ticket), one, "claim"},
		{"signed 61 s ago", h, since(-61), one, "claim"},
		{"signed 61 s ahead", h, since(61), one, "claim"},
		{"exp 61 s after iat", h, c(fmt.Sprintf(`"exp":%d`, now+60), fmt.Sprintf(`"exp":%d`, now+61)), one, "claim"},
		{"exp 59 s after iat", h, c(fmt.Sprintf(`"exp":%d`, now+60), fmt.Sprintf(`"exp":%d`, now+59)), one, "claim"},
		{"auth_time a second after iat", h, c(fmt.Sprintf(`"auth_time":%d`, now-300), fmt.Sprintf(`"auth_time":%d`, now+1)), one, "claim"},
		{"auth_time 0", h, c(fmt.Sprintf(`"auth_time":%d`, now-300), `"auth_time":0`), one, "claim"},
		{"auth_time a string", h, c(fmt.Sprintf(`"auth_time":%d`, now-300), fmt.Sprintf(`"auth_time":"%d"`, now-300)), one, "claim"},
		{"auth_time with a fraction", h, c(fmt.Sprintf(`"auth_time":%d`, now-300), fmt.Sprintf(`"auth_time":%d.5`, now-300)), one, "claim"},
		{"auth_time with an exponent", h, c(fmt.Sprintf(`"auth_time":%d`, now-300), `"auth_time":1e9`), one, "claim"},
		{"auth_time null", h, c(fmt.Sprintf(`"auth_time":%d`, now-300), `"auth_time":null`), one, "claim"},
		{"no auth_time", h, c(fmt.Sprintf(`"auth_time":%d,`, now-300), ""), one, "claim"},
		{"auth_time twice", h, c(fmt.Sprintf(`"auth_time":%d`, now-300), fmt.Sprintf(`"auth_time":%d,"auth_time":%d`, now-86400, now-300)), one, "claim"},
		{"Auth_Time beside auth_time", h, c(fmt.Sprintf(`"auth_time":%d`, now-300), fmt.Sprintf(`"auth_time":%d,"Auth_Time":%d`, now-86400, now-300)), one, "claim"},
		{"a claim more", h, c(`{"iss"`, `{"role":"owner","iss"`), one, "claim"},
		{"no jti", h, c(`,"jti":"`+vecJTI+`"`, ""), one, "claim"},
		{"a jti of 21 characters", h, c(vecJTI, vecJTI[:21]), one, "claim"},
		{"a jti's second spelling", h, c(vecJTI, notCanonical(vecJTI)), one, "claim"},
		{"an ID token's claims under the statement's type", h, idToken, one, "claim"},
		{"a list", h, "[" + claims + "]", one, "malformed"},
	} {
		text, err := sign(s.name, s.head, s.payload, s.key)
		if err != nil {
			return nil, err
		}
		out.Statements = append(out.Statements, StatementCase{Name: s.name, Statement: text, Now: now, Result: s.result})
	}
	// What follows spoils the first statement, whose signature is kept.
	good := out.Statements[0].Statement
	cut := strings.LastIndexByte(good, '.')
	input, sig := good[:cut], good[cut+1:]
	raw, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil {
		return nil, err
	}
	twin := slices.Clone(raw)
	new(big.Int).Sub(elliptic.P256().Params().N, new(big.Int).SetBytes(raw[32:])).FillBytes(twin[32:])
	flipped := slices.Clone(raw)
	flipped[40] ^= 1
	parts := strings.Split(good, ".")
	for _, s := range []struct{ name, text, result string }{
		{"the first with its signature's twin, (r, n-s): ECDSA's own, for the same claims", input + "." + b64(twin), "ok"},
		{"a bit of its signature changed", input + "." + b64(flipped), "signature"},
		{"a signature of 63 bytes", input + "." + b64(raw[:63]), "signature"},
		{"no signature", input + ".", "signature"},
		{"another payload under its signature", parts[0] + "." + b64([]byte(c(vecSub, vecOther))) + "." + sig, "signature"},
		{"two segments", input, "malformed"},
		{"= padding", good + "==", "malformed"},
		{"a second spelling of its signature", input + "." + notCanonicalTail(sig), "malformed"},
		{"a newline after it", good + "\n", "malformed"},
		{"empty", "", "malformed"},
		{"1025 characters", good + strings.Repeat("A", contract.MaxSignInStatement+1-len(good)), "malformed"},
	} {
		out.Statements = append(out.Statements, StatementCase{Name: s.name, Statement: s.text, Now: now, Result: s.result})
	}
	// The first again, at the edges of its life.
	for _, s := range []struct {
		name   string
		now    int64
		result string
	}{
		{"the first, 60 s later", now + 60, "ok"},
		{"the first, 61 s later", now + 61, "claim"},
		{"the first, on a clock 60 s behind", now - 60, "ok"},
		{"the first, on a clock 61 s behind", now - 61, "claim"},
	} {
		out.Statements = append(out.Statements, StatementCase{Name: s.name, Statement: good, Now: s.now, Result: s.result})
	}
	for _, s := range out.Statements {
		if got := readStatement(out, s); got != s.Result {
			return nil, fmt.Errorf("contractvec: statement %q reads as %q, the design asks %q", s.Name, got, s.Result)
		}
	}
	return out, nil
}

// notCanonicalTail is s, unpadded base64url of 64 bytes, with the spare bits
// of its last character set.
func notCanonicalTail(s string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	return s[:len(s)-1] + string(alphabet[strings.IndexByte(alphabet, s[len(s)-1])|1])
}

// ---------------------------------------------------------------------------
// wire-ticket-calls.json
// ---------------------------------------------------------------------------

// WireTicketCalls is wire-ticket-calls.json.
type WireTicketCalls struct {
	Format      string         `json:"format"`
	Version     int            `json:"version"`
	Kind        string         `json:"kind"`
	Description string         `json:"description"`
	Calls       []CallCase     `json:"calls"`
	Reads       []WireCase     `json:"reads"`
	Outcomes    []OutcomeCase  `json:"outcomes"`
	Words       []TicketWord   `json:"words"`
	Acts        []TicketActRow `json:"acts"`
}

// CallCase is an act's body, and, when it is taken, the form's own members.
// A body that no JSON file can hold is in base64, its value absent.
type CallCase struct {
	Name       string          `json:"name"`
	Act        string          `json:"act"`
	Value      json.RawMessage `json:"value,omitempty"`
	BodyBase64 string          `json:"body_base64,omitempty"`
	Valid      bool            `json:"valid"`
	Form       json.RawMessage `json:"form,omitempty"`
}

// OutcomeCase is the app's answer to a call of act, or to a read or a stop
// of one.
type OutcomeCase struct {
	Name  string          `json:"name"`
	Act   string          `json:"act"`
	To    string          `json:"to"`
	Value json.RawMessage `json:"value"`
	Valid bool            `json:"valid"`
}

// TicketWord is one word of an answer: its HTTP status, whether the page
// sends the act again by itself, the acts refused with it, and whether a
// read says that its call was.
type TicketWord struct {
	Name   string   `json:"name"`
	Status int      `json:"status"`
	Resent bool     `json:"resent"`
	Acts   []string `json:"acts"`
	Read   bool     `json:"read"`
}

// TicketActRow is one act as the console, the platform and the app read it.
type TicketActRow struct {
	Name   string   `json:"name"`
	Item   bool     `json:"item"`
	Roles  []string `json:"roles"`
	SignIn string   `json:"sign_in"`
}

func readCall(act string, raw []byte) json.RawMessage {
	c, err := contract.ReadTicketCall(act, raw)
	if err != nil {
		return nil
	}
	return c.Form()
}

func ticketReadValid(raw []byte) bool {
	var r contract.TicketRead
	return json.Unmarshal(raw, &r) == nil && r.Validate() == nil
}

func outcomeValid(act, to string, raw []byte) bool {
	var o contract.TicketOutcome
	if json.Unmarshal(raw, &o) != nil {
		return false
	}
	if to == "read" {
		return o.ValidateRead(act) == nil
	}
	return o.ValidateFor(act) == nil
}

func ticketActNames() []string {
	var out []string
	for _, a := range contract.TicketActs("mailie") {
		out = append(out, a.Name)
	}
	return out
}

// done is an act's outcome when it ends well.
func doneOutcome(act string) contract.TicketOutcome {
	o := contract.TicketOutcome{State: contract.TicketDone, ItemID: ptr(vecMailbox), StateSeq: ptr(vecSeq)}
	switch act {
	case contract.TicketMailboxLinkStart:
		o.ItemID = ptr(vecLink)
		fallthrough
	case contract.TicketMailboxAuthorizeStart:
		o.StateSeq, o.Data = nil, mustRaw(contract.TicketStart{URL: vecStartURL})
	}
	return o
}

const vecStartURL = "https://accounts.google.com/o/oauth2/v2/auth?client_id=x&state=y"

func refusedOutcome(code string) contract.TicketOutcome {
	o := contract.TicketOutcome{State: contract.TicketRefused, Code: &code}
	if code == contract.CodeRateLimited {
		o.RetryAfter = ptr[int64](12)
	}
	return o
}

func wireTicketCalls() (any, error) {
	out := WireTicketCalls{
		Format: Format, Version: 1, Kind: "wire-ticket-calls",
		Description: "Between the console's page and an app (SPEC section 11.25). acts: Mailie's ticket acts, the reference app's too: whether each names an item, the roles the redeem takes, and what it asks of the sign-in. calls: bodies of POST {prefix}{act}, valid when contract.ReadTicketCall takes them, and form then the form's own members, which it does not judge but for a member given twice and text that is not UTF-8, refused at any depth; body_base64 is a body, in base64, that no JSON file can hold. reads: bodies of {prefix}status and {prefix}stop. outcomes: the app's answers, to an act (to: act) or to a read or a stop of a call of that act (to: read), valid when contract.TicketOutcome is and ValidateFor or ValidateRead takes it. words: v0.15.0's words, and which of Mailie's six acts each answers, with its HTTP status, whether the page sends the act again by itself (resent), and whether a read may say that its call was refused with it.",
	}
	acts := ticketActNames()
	for _, a := range contract.TicketActs("mailie") {
		out.Acts = append(out.Acts, TicketActRow{Name: a.Name, Item: a.Item, Roles: a.Roles, SignIn: a.SignIn})
	}
	var errs []error
	ticket := formatTicket(vecSecret())
	call := func(name, act string, raw json.RawMessage, form string) {
		got := readCall(act, raw)
		if string(got) != form {
			errs = append(errs, fmt.Errorf("contractvec: call %q reads as %s, the design asks %s", name, got, form))
		}
		out.Calls = append(out.Calls, CallCase{Name: name, Act: act, Value: bigValue(raw), Valid: form != "", Form: json.RawMessage(form)})
	}
	body := func(item, rest string) json.RawMessage {
		return json.RawMessage(`{"ticket":"` + ticket + `","workspace_id":"` + vecTicketTeam + `","item_id":` + item + rest + `}`)
	}
	add := body("null", `,"address":"ana@example.test","password":"not a password"`)
	call("mailbox.add, with its form", contract.TicketMailboxAdd, add, `{"address":"ana@example.test","password":"not a password"}`)
	call("a finish, with no form", contract.TicketMailboxAuthorizeFinish, body(`"`+vecMailbox+`"`, ""), `{}`)
	call("the form before the three members", contract.TicketMailboxPassword,
		json.RawMessage(`{"password":"x","item_id":"`+vecMailbox+`","workspace_id":"`+vecTicketTeam+`","ticket":"`+ticket+`"}`), `{"password":"x"}`)
	call("a form of every kind of value, unread", contract.TicketMailboxAdd, body("null", `,"imap":{"host":"imap.example.test","port":993},"list":[1,null],"none":null,"<b>":true`),
		`{"imap":{"host":"imap.example.test","port":993},"list":[1,null],"none":null,"<b>":true}`)
	call("Ticket beside ticket, a member of the form", contract.TicketMailboxAdd, body("null", `,"Ticket":"x"`), `{"Ticket":"x"}`)
	pad := func(n int) json.RawMessage {
		empty := body("null", `,"p":""`)
		return edit(empty, `"p":""`, `"p":"`+strings.Repeat("a", n-len(empty))+`"`)
	}
	call("65536 bytes", contract.TicketMailboxAdd, pad(contract.TicketCallBodyLimit), string(edit(json.RawMessage(`{"p":""}`), `""`, `"`+strings.Repeat("a", contract.TicketCallBodyLimit-len(body("null", `,"p":""`)))+`"`)))
	out.Calls[len(out.Calls)-1].Form = bigValue(out.Calls[len(out.Calls)-1].Form)
	call("65537 bytes", contract.TicketMailboxAdd, pad(contract.TicketCallBodyLimit+1), "")
	call("no item where the act names one", contract.TicketMailboxPassword, body("null", ""), "")
	call("an item where the act names none", contract.TicketMailboxAdd, body(`"`+vecMailbox+`"`, ""), "")
	call("an act nobody has", "mailbox.nothing", add, "")
	call("a read's name for an act", "status", add, "")
	call("no item_id", contract.TicketMailboxAdd, edit(add, `,"item_id":null`, ""), "")
	call("no ticket", contract.TicketMailboxAdd, edit(add, `"ticket":"`+ticket+`",`, ""), "")
	call("ticket null", contract.TicketMailboxAdd, edit(add, `"`+ticket+`"`, "null"), "")
	call("workspace_id null", contract.TicketMailboxAdd, edit(add, `"`+vecTicketTeam+`"`, "null"), "")
	call("no ticket, and a Ticket", contract.TicketMailboxAdd, edit(add, `"ticket"`, `"Ticket"`), "")
	call("a ticket of 49 characters", contract.TicketMailboxAdd, edit(add, ticket, ticket[:49]), "")
	call("a workspace that is no UUID", contract.TicketMailboxAdd, edit(add, vecTicketTeam, "team"), "")
	call("item_id a number", contract.TicketMailboxPassword, edit(add, `"item_id":null`, `"item_id":7`), "")
	call("ticket twice", contract.TicketMailboxAdd, edit(add, `{"ticket"`, `{"ticket":"`+ticket+`","ticket"`), "")
	call("a member of the form twice", contract.TicketMailboxAdd, body("null", `,"password":"x","password":"y"`), "")
	call("a member twice inside the form", contract.TicketMailboxAdd, body("null", `,"imap":{"host":"a","host":"b"}`), "")
	call("a member twice deep inside the form", contract.TicketMailboxAdd, body("null", `,"imap":[{"a":{"host":"a","port":1,"host":"a"}}]`), "")
	for _, c := range []struct{ name, rest string }{
		{"invalid UTF-8 in the form", ",\"name\":\"Ana \xff\""},
		{"invalid UTF-8 in a name of the form", ",\"na\xc3me\":\"Ana\""},
		{"invalid UTF-8 deep inside the form", ",\"imap\":{\"host\":[\"\xed\xa0\x80\"]}"},
		{"half a surrogate pair in the form", `,"name":"Ana \ud800"`},
	} {
		raw := body("null", c.rest)
		if readCall(contract.TicketMailboxAdd, raw) != nil {
			errs = append(errs, fmt.Errorf("contractvec: call %q is taken", c.name))
		}
		out.Calls = append(out.Calls, CallCase{Name: c.name, Act: contract.TicketMailboxAdd, BodyBase64: base64.StdEncoding.EncodeToString(raw)})
	}
	call("a list", contract.TicketMailboxAdd, json.RawMessage("["+string(add)+"]"), "")
	call("null", contract.TicketMailboxAdd, json.RawMessage("null"), "")

	for _, r := range []struct {
		name, raw string
		valid     bool
	}{
		{"a read", `{"ticket":"` + ticket + `"}`, true},
		{"no ticket", `{}`, false},
		{"ticket null", `{"ticket":null}`, false},
		{"a ticket's second spelling", `{"ticket":"` + notCanonical(ticket) + `"}`, false},
		{"a member more", `{"ticket":"` + ticket + `","act":"mailbox.add"}`, false},
		{"ticket twice", `{"ticket":"` + ticket + `","ticket":"` + ticket + `"}`, false},
		{"Ticket for ticket", `{"Ticket":"` + ticket + `"}`, false},
		{"the ticket alone", `"` + ticket + `"`, false},
	} {
		if ticketReadValid([]byte(r.raw)) != r.valid {
			errs = append(errs, fmt.Errorf("contractvec: read %q: valid should be %v", r.name, r.valid))
		}
		out.Reads = append(out.Reads, WireCase{Name: r.name, Value: json.RawMessage(r.raw), Valid: r.valid})
	}

	outcome := func(name, act, to string, raw json.RawMessage, valid bool) {
		name = act + ", to " + map[string]string{"act": "the act", "read": "a read"}[to] + ": " + name
		if outcomeValid(act, to, raw) != valid {
			errs = append(errs, fmt.Errorf("contractvec: outcome %q: valid should be %v", name, valid))
		}
		out.Outcomes = append(out.Outcomes, OutcomeCase{Name: name, Act: act, To: to, Value: raw, Valid: valid})
	}
	both := func(name, act string, raw json.RawMessage, valid bool) {
		outcome(name, act, "act", raw, valid)
		outcome(name, act, "read", raw, valid)
	}
	running := mustRaw(contract.TicketOutcome{State: contract.TicketRunning})
	unknown := mustRaw(contract.TicketOutcome{State: contract.TicketUnknown})
	for _, act := range acts {
		both("done", act, mustRaw(doneOutcome(act)), true)
		both("running", act, running, true)
	}
	both("a member the page does not know, ignored", contract.TicketMailboxAdd, edit(running, `"state":"running"`, `"state":"running","step":2`), true)
	both("unknown: no note of the ticket", contract.TicketMailboxAdd, unknown, true)
	for _, code := range []string{contract.CodeRateLimited, contract.CodeTryAgain, contract.CodeInvalid} {
		raw := edit(unknown, `"code":null`, `"code":"`+code+`"`)
		if code == contract.CodeRateLimited {
			raw = edit(raw, `"retry_after":null`, `"retry_after":1`)
		}
		outcome("unknown: "+code, contract.TicketMailboxAdd, "read", raw, true)
		outcome("unknown: "+code, contract.TicketMailboxAdd, "act", raw, false)
	}
	refused := func(code string) json.RawMessage { return mustRaw(refusedOutcome(code)) }
	for _, code := range contract.TicketCodes() {
		w := TicketWord{Name: code, Status: contract.TicketCodeStatus(code), Resent: contract.TicketCodeResends(code), Acts: []string{}}
		for _, act := range acts {
			if outcomeValid(act, "act", refused(code)) {
				w.Acts = append(w.Acts, act)
				w.Read = w.Read || outcomeValid(act, "read", refused(code))
			}
		}
		out.Words = append(out.Words, w)
	}
	retry := func(code string, after string) json.RawMessage {
		return edit(mustRaw(contract.TicketOutcome{State: contract.TicketRefused, Code: &code}), `"retry_after":null`, `"retry_after":`+after)
	}
	add2, start := mustRaw(doneOutcome(contract.TicketMailboxAdd)), mustRaw(doneOutcome(contract.TicketMailboxLinkStart))
	url := func(u string) json.RawMessage {
		o := doneOutcome(contract.TicketMailboxLinkStart)
		o.Data = mustRaw(contract.TicketStart{URL: u})
		return mustRaw(o)
	}
	for _, o := range []struct {
		name, act string
		raw       json.RawMessage
		valid     bool
	}{
		{"rate_limited, in an hour", contract.TicketMailboxAdd, retry(contract.CodeRateLimited, "3600"), true},
		{"try_again, in 2 s", contract.TicketMailboxAdd, retry(contract.CodeTryAgain, "2"), true},
		{"memberships_behind, in 2 s", contract.TicketMailboxAdd, retry(contract.CodeMembershipsBehind, "2"), true},
		{"memberships_unconfirmed, in 60 s", contract.TicketMailboxAdd, retry(contract.CodeMembershipsUnconfirmed, "60"), true},
		{"rate_limited with no retry_after", contract.TicketMailboxAdd, retry(contract.CodeRateLimited, "null"), false},
		{"retry_after 0", contract.TicketMailboxAdd, retry(contract.CodeRateLimited, "0"), false},
		{"retry_after 3601", contract.TicketMailboxAdd, retry(contract.CodeRateLimited, "3601"), false},
		{"retry_after 1.5", contract.TicketMailboxAdd, retry(contract.CodeTryAgain, "1.5"), false},
		{"retry_after with stopped", contract.TicketMailboxAdd, retry(contract.CodeStopped, "2"), false},
		{"retry_after with done", contract.TicketMailboxAdd, edit(add2, `"retry_after":null`, `"retry_after":2`), false},
		{"refused with no word", contract.TicketMailboxAdd, edit(running, "running", "refused"), false},
		{"refused with a word the kit does not know", contract.TicketMailboxAdd, edit(refused(contract.CodeStopped), "stopped", "too_bad"), false},
		{"refused with an item", contract.TicketMailboxAdd, edit(refused(contract.CodeAlreadyAdded), `"item_id":null`, `"item_id":"`+vecMailbox+`"`), false},
		{"refused with data", contract.TicketMailboxAdd, edit(refused(contract.CodeStopped), `"data":null`, `"data":{}`), false},
		{"unknown with not_open", contract.TicketMailboxAdd, edit(unknown, `"code":null`, `"code":"not_open"`), false},
		{"running with a word", contract.TicketMailboxAdd, edit(running, `"code":null`, `"code":"try_again"`), false},
		{"running with an item", contract.TicketMailboxAdd, edit(running, `"item_id":null`, `"item_id":"`+vecMailbox+`"`), false},
		{"running with data", contract.TicketMailboxAdd, edit(running, `"data":null`, `"data":{}`), false},
		{"done with a word", contract.TicketMailboxAdd, edit(add2, `"code":null`, `"code":"stopped"`), false},
		{"done with no item", contract.TicketMailboxAdd, edit(add2, `"item_id":"`+vecMailbox+`"`, `"item_id":null`), false},
		{"done with no state_seq", contract.TicketMailboxAdd, edit(add2, fmt.Sprintf(`"state_seq":%d`, vecSeq), `"state_seq":null`), false},
		{"done with state_seq 0", contract.TicketMailboxAdd, edit(add2, fmt.Sprintf(`"state_seq":%d`, vecSeq), `"state_seq":0`), false},
		{"done with data", contract.TicketMailboxAdd, edit(add2, `"data":null`, `"data":{}`), false},
		{"a start done with a state_seq", contract.TicketMailboxLinkStart, edit(start, `"state_seq":null`, `"state_seq":7`), false},
		{"a start done with no data", contract.TicketMailboxLinkStart, edit(start, string(mustRaw(contract.TicketStart{URL: vecStartURL})), "null"), false},
		{"a start done with no url", contract.TicketMailboxLinkStart, edit(start, string(mustRaw(contract.TicketStart{URL: vecStartURL})), "{}"), false},
		{"a start's data with a member more, ignored", contract.TicketMailboxLinkStart, edit(start, `{"url"`, `{"provider":"google","url"`), true},
		{"a url of 4096 characters", contract.TicketMailboxLinkStart, url("https://a.test/" + strings.Repeat("a", 4096-15)), true},
		{"a url of 4097 characters", contract.TicketMailboxLinkStart, url("https://a.test/" + strings.Repeat("a", 4097-15)), false},
		{"an http url", contract.TicketMailboxLinkStart, url("http://accounts.google.com/"), false},
		{"a javascript url", contract.TicketMailboxLinkStart, url("javascript:alert(1)"), false},
		{"a url with a user", contract.TicketMailboxLinkStart, url("https://accounts.google.com@evil.test/"), false},
		{"a url with a fragment", contract.TicketMailboxLinkStart, url(vecStartURL + "#x"), false},
		{"a url with a space", contract.TicketMailboxLinkStart, url("https://accounts.google.com/ x"), false},
		{"a url with a letter that is not ASCII", contract.TicketMailboxLinkStart, url("https://accounts.google.com/é"), false},
		{"a url with a backslash, which a browser reads as a slash", contract.TicketMailboxLinkStart, url(`https://evil.test\@accounts.google.com/`), false},
		{"a url with no host", contract.TicketMailboxLinkStart, url("https:///x"), false},
		{"a state the kit does not know", contract.TicketMailboxAdd, edit(running, "running", "waiting"), false},
		{"no data", contract.TicketMailboxAdd, edit(running, `,"data":null`, ""), false},
		{"no state", contract.TicketMailboxAdd, edit(running, `"state":"running",`, ""), false},
		{"State for state", contract.TicketMailboxAdd, edit(running, `"state"`, `"State"`), false},
		{"an act nobody has", "mailbox.nothing", running, false},
	} {
		both(o.name, o.act, o.raw, o.valid)
	}
	return out, errors.Join(errs...)
}

// ---------------------------------------------------------------------------
// wire-v015.json
// ---------------------------------------------------------------------------

// WireV015 is wire-v015.json.
type WireV015 struct {
	Format      string            `json:"format"`
	Version     int               `json:"version"`
	Kind        string            `json:"kind"`
	Description string            `json:"description"`
	Sections    []TicketedSection `json:"sections"`
}

// TicketedSection is a section, and the ticket acts it lists: null when it
// has no ticket_acts.
type TicketedSection struct {
	Name       string          `json:"name"`
	Value      json.RawMessage `json:"value"`
	Valid      bool            `json:"valid"`
	TicketActs []string        `json:"ticket_acts"`
}

func readSection(raw []byte) (contract.SettingsDoc, bool) {
	var d contract.SettingsDoc
	if contract.DecodeStrict(raw, &d) != nil || d.Validate() != nil {
		return contract.SettingsDoc{}, false
	}
	return d, true
}

func wireV015() (any, error) {
	out := WireV015{
		Format: Format, Version: 1, Kind: "wire-v015",
		Description: "A section's ticket_acts (SPEC section 11.25): the ticket acts the app runs now, on Mailie's email-accounts and the reference app's numbers alone; an app that runs none leaves the member out. sections: settings documents (PUT /contract/v1/workspaces/{id}/settings/{section}), valid as wire-settings.json's are, and ticket_acts then the acts listed, null when the member is absent, which a platform reads as none.",
	}
	six := ticketActNames()
	quoted := func(names ...string) string { return string(mustRaw(names)) }
	doc := func(app, section string, data any) json.RawMessage {
		return mustRaw(sectionDoc(app, section, data, func(d *contract.SettingsDoc) { d.WorkspaceID = vecTicketTeam }))
	}
	with := func(raw json.RawMessage, acts string) json.RawMessage {
		i := bytes.Index(raw, []byte(`,"data":`))
		return json.RawMessage(string(raw[:i]) + `,"ticket_acts":` + acts + string(raw[i:]))
	}
	emails := doc("mailie", contract.SectionEmailAccounts, vecEmailAccounts(nil))
	for _, c := range []struct {
		name string
		raw  json.RawMessage
		want []string
		ok   bool
	}{
		{"mailie's email-accounts, absent", emails, nil, true},
		{"mailie's email-accounts, none now", with(emails, "[]"), []string{}, true},
		{"mailie's email-accounts, all six", with(emails, quoted(six...)), six, true},
		{"mailie's email-accounts, some of the six, in another order", with(emails, quoted(six[1], six[0])), []string{six[1], six[0]}, true},
		{"the reference app's numbers, all six", with(doc(contract.ReferenceApp, contract.SectionNumbers, vecNumbers(nil)), quoted(six...)), six, true},
		{"null", with(emails, "null"), nil, false},
		{"a string", with(emails, `"mailbox.add"`), nil, false},
		{"null in the list", with(emails, `["mailbox.add",null]`), nil, false},
		{"an act twice", with(emails, quoted(six[0], six[0])), nil, false},
		{"an act nobody has", with(emails, quoted("mailbox.nothing")), nil, false},
		{"a command's kind", with(emails, quoted("item.rename")), nil, false},
		{"an empty name", with(emails, quoted("")), nil, false},
		{"the member twice", with(with(emails, "[]"), "[]"), nil, false},
		{"Ticket_Acts", edit(with(emails, "[]"), "ticket_acts", "Ticket_Acts"), nil, false},
		{"mailie's permissions, none now", with(doc("mailie", contract.SectionPermissions, vecPermissions(nil)), "[]"), nil, false},
		{"mailie's permissions, all six", with(doc("mailie", contract.SectionPermissions, vecPermissions(nil)), quoted(six...)), nil, false},
		{"wappie's mcp, none now", with(doc("wappie", contract.SectionMCP, vecMCP(nil)), "[]"), nil, false},
		{"wappie's numbers, a mailbox's act", with(doc("wappie", contract.SectionNumbers, vecNumbers(nil)), quoted(six[0])), nil, false},
		{"the reference app's integrations, none now", with(doc(contract.ReferenceApp, contract.SectionIntegrations, vecIntegrations(nil)), "[]"), nil, false},
	} {
		d, ok := readSection(c.raw)
		if ok != c.ok || !slices.Equal(d.TicketActs, c.want) || (d.TicketActs == nil) != (c.want == nil) {
			return nil, fmt.Errorf("contractvec: section %q reads as %v %q, the design asks %v %q", c.name, ok, d.TicketActs, c.ok, c.want)
		}
		out.Sections = append(out.Sections, TicketedSection{Name: c.name, Value: c.raw, Valid: c.ok, TicketActs: c.want})
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// The frozen files, read
// ---------------------------------------------------------------------------

func TestEveryTicketVectorHolds(t *testing.T) {
	var f Tickets
	read(t, "tickets.json", &f)
	header(t, "tickets.json", f.Format, f.Version, f.Kind, "tickets")
	if f.Label != contract.TicketHashLabel {
		t.Errorf("label %q", f.Label)
	}
	for _, c := range f.Tickets {
		raw, err := hex.DecodeString(c.SecretHex)
		if err != nil || len(raw) != 32 {
			t.Fatalf("%s: %v", c.Name, err)
		}
		// From the definition, not through the package.
		sum := sha256.Sum256(append(append([]byte(f.Label), 0), raw...))
		if got := hex.EncodeToString(sum[:]); got != c.Hash {
			t.Errorf("%s: hash %s", c.Name, got)
		}
		parsed, err := contract.ParseTicket(c.Ticket)
		if err != nil || parsed.Hash() != c.Hash || contract.TicketHash([32]byte(raw)) != c.Hash || len(c.Ticket) != contract.TicketLen {
			t.Errorf("%s: %v", c.Name, err)
		}
	}
	for _, c := range f.Refused {
		if parsed, err := contract.ParseTicket(c.Ticket); !errors.Is(err, contract.ErrTicket) || parsed != (contract.ParsedTicket{}) {
			t.Errorf("refused %q: %v", c.Name, err)
		}
	}
}

func TestEveryWireTicketVectorHolds(t *testing.T) {
	var f WireTickets
	read(t, "wire-tickets.json", &f)
	header(t, "wire-tickets.json", f.Format, f.Version, f.Kind, "wire-tickets")
	var redeems, answers []bool
	for _, c := range f.Redeems {
		if redeemValid(c.App, c.Value) != c.Valid {
			t.Errorf("redeem %q: valid should be %v", c.Name, c.Valid)
		}
		redeems = append(redeems, c.Valid)
	}
	for _, c := range f.Answers {
		if ticketAnswerValid(c.Value) != c.Valid {
			t.Errorf("answer %q: valid should be %v", c.Name, c.Valid)
		}
		answers = append(answers, c.Valid)
	}
	bothWays(t, "redeems", redeems)
	bothWays(t, "answers", answers)
}

func TestEverySignInStatementVectorHolds(t *testing.T) {
	var f SignInStatements
	read(t, "signin-statements.json", &f)
	header(t, "signin-statements.json", f.Format, f.Version, f.Kind, "signin-statements")
	if f.Type != contract.SignInStatementType {
		t.Errorf("type %q", f.Type)
	}
	parsed, err := contract.ParseTicket(f.Ticket)
	if err != nil || parsed.Hash() != f.TicketHash {
		t.Errorf("the ticket's hash: %v", err)
	}
	seen := map[string]bool{}
	for _, c := range f.Statements {
		if got := readStatement(&f, c); got != c.Result {
			t.Errorf("statement %q: %s, want %s", c.Name, got, c.Result)
		}
		seen[c.Result] = true
	}
	for _, want := range []string{"ok", "malformed", "header", "unknown_key", "signature", "claim"} {
		if !seen[want] {
			t.Errorf("no statement is %s", want)
		}
	}
}

func TestEveryWireTicketCallVectorHolds(t *testing.T) {
	var f WireTicketCalls
	read(t, "wire-ticket-calls.json", &f)
	header(t, "wire-ticket-calls.json", f.Format, f.Version, f.Kind, "wire-ticket-calls")
	var valid []bool
	for _, c := range f.Calls {
		body := compactRaw(t, c.Value)
		if c.BodyBase64 != "" {
			var err error
			if body, err = base64.StdEncoding.DecodeString(c.BodyBase64); err != nil || c.Value != nil {
				t.Fatalf("call %q: %v", c.Name, err)
			}
		}
		got := readCall(c.Act, body)
		if (got != nil) != c.Valid || c.Valid && !bytes.Equal(got, compactRaw(t, c.Form)) {
			t.Errorf("call %q: valid should be %v, form %s", c.Name, c.Valid, got)
		}
		valid = append(valid, c.Valid)
	}
	bothWays(t, "calls", valid)
	for _, c := range f.Reads {
		if ticketReadValid(c.Value) != c.Valid {
			t.Errorf("read %q: valid should be %v", c.Name, c.Valid)
		}
	}
	for _, c := range f.Outcomes {
		if outcomeValid(c.Act, c.To, c.Value) != c.Valid {
			t.Errorf("outcome %q: valid should be %v", c.Name, c.Valid)
		}
	}
	var words []string
	for _, w := range f.Words {
		words = append(words, w.Name)
		if contract.TicketCodeStatus(w.Name) != w.Status || contract.TicketCodeResends(w.Name) != w.Resent {
			t.Errorf("word %s: status or resent", w.Name)
		}
		read := false
		for _, act := range ticketActNames() {
			o := mustRaw(refusedOutcome(w.Name))
			if outcomeValid(act, "act", o) != slices.Contains(w.Acts, act) {
				t.Errorf("word %s of %s", w.Name, act)
			}
			read = read || outcomeValid(act, "read", o)
		}
		if read != w.Read {
			t.Errorf("word %s in a read: %v", w.Name, read)
		}
	}
	if !slices.Equal(words, contract.TicketCodes()) {
		t.Errorf("words %q", words)
	}
	var rows []TicketActRow
	for _, a := range contract.TicketActs(contract.ReferenceApp) {
		rows = append(rows, TicketActRow{Name: a.Name, Item: a.Item, Roles: a.Roles, SignIn: a.SignIn})
	}
	if string(mustRaw(rows)) != string(mustRaw(f.Acts)) {
		t.Errorf("acts %+v", f.Acts)
	}
}

// compactRaw is raw with the file's indentation taken out.
func compactRaw(t *testing.T, raw json.RawMessage) []byte {
	t.Helper()
	if len(raw) == 0 {
		return nil
	}
	var b bytes.Buffer
	if err := json.Compact(&b, raw); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestEveryWireV015VectorHolds(t *testing.T) {
	var f WireV015
	read(t, "wire-v015.json", &f)
	header(t, "wire-v015.json", f.Format, f.Version, f.Kind, "wire-v015")
	var valid []bool
	for _, c := range f.Sections {
		d, ok := readSection(c.Value)
		if ok != c.Valid || !slices.Equal(d.TicketActs, c.TicketActs) || (d.TicketActs == nil) != (c.TicketActs == nil) {
			t.Errorf("section %q: %v %q", c.Name, ok, d.TicketActs)
		}
		if ok {
			// What is read is written back as it was, absent included.
			if again := mustRaw(d); bytes.Contains(again, []byte("ticket_acts")) != (c.TicketActs != nil) {
				t.Errorf("section %q written again: %s", c.Name, again)
			}
		}
		valid = append(valid, c.Valid)
	}
	bothWays(t, "sections", valid)
}

// The design's tables of words (5.9, 5.11) and of statuses (5.8), written out: the
// vectors are made from the package, so this is what holds the package.
func TestTheWordsAreTheDesigns(t *testing.T) {
	const add, password = contract.TicketMailboxAdd, contract.TicketMailboxPassword
	const linkStart, linkFinish = contract.TicketMailboxLinkStart, contract.TicketMailboxLinkFinish
	const authStart, authFinish = contract.TicketMailboxAuthorizeStart, contract.TicketMailboxAuthorizeFinish
	all := []string{add, password, linkStart, linkFinish, authStart, authFinish}
	places, finishes := []string{add, linkStart, linkFinish, authStart, authFinish}, []string{linkFinish, authFinish}
	want := map[string][]string{
		"ticket_refused": all, "try_again": all, "memberships_behind": all, "memberships_unconfirmed": all, "reauth_required": all, "rate_limited": all,
		"invalid_request": all, "not_open": all, "account_inactive": all, "no_account_key": all, "stopped": all, "app_failed": all,
		"not_authorized": all, "not_found": all, "state_changed": all, "team_closed": all, "team_withheld": all, "workspace_busy": all,
		"login_refused": {add, password}, "connect_failed": {add, password, linkFinish, authFinish}, "invalid_value": {add, password, linkStart},
		"already_added": {add, linkFinish}, "not_current_text": {add, linkStart, linkFinish}, "capacity_reached": places, "storage_paused": places,
		"operator_off": {linkStart, linkFinish, authStart, authFinish}, "consent_declined": finishes, "scope_missing": finishes, "mailbox_refused": finishes,
		"unproved": finishes, "no_address": {linkFinish}, "link_ended": finishes, "return_missing": finishes,
	}
	codes := contract.TicketCodes()
	if len(codes) != len(want) || len(want) != 33 {
		t.Errorf("%d words, want %d", len(codes), len(want))
	}
	status := map[string]int{"invalid_request": http.StatusBadRequest, "not_open": http.StatusNotFound, "rate_limited": http.StatusTooManyRequests}
	for _, code := range codes {
		for _, act := range all {
			if got := outcomeValid(act, "act", mustRaw(refusedOutcome(code))); got != slices.Contains(want[code], act) {
				t.Errorf("%s of %s: %v", code, act, got)
			}
		}
		s := status[code]
		if s == 0 {
			s = http.StatusOK
		}
		resent := code == "ticket_refused" || code == "try_again" || code == "memberships_behind"
		noted := code != "ticket_refused" && code != "invalid_request" && code != "return_missing"
		if got := outcomeValid(want[code][0], "read", mustRaw(refusedOutcome(code))); got != noted {
			t.Errorf("%s in a read: %v", code, got)
		}
		if contract.TicketCodeStatus(code) != s || contract.TicketCodeResends(code) != resent {
			t.Errorf("%s: status %d, sent again %v", code, contract.TicketCodeStatus(code), contract.TicketCodeResends(code))
		}
	}
	if contract.TicketCodeStatus("") != http.StatusOK || contract.TicketCodeResends("") {
		t.Error("no word")
	}
	if got := contract.TicketStates(); !slices.Equal(got, []string{"running", "done", "refused", "unknown"}) {
		t.Errorf("states %q", got)
	}
}
