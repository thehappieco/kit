package contract

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"time"
	"unique"

	"github.com/thehappieco/kit/jose"
)

// A ticketed act (SPEC section 11.25; the platform's decision 0081): the
// console's page calls an app directly, and a ticket, good once and for two
// minutes, tells the app who the person is. The page asks the console's
// server for the ticket, sends it to the app with the form, and the app
// redeems it over the contract: POST /contract/v1/tickets/redeem. This file
// is the ticket, its redeem and id.'s statement; ticketcall.go is what goes
// between the page and the app.

// The ticket's text: "thc_tk_" and 32 random bytes in unpadded base64url, 50
// ASCII characters in all.
const (
	TicketPrefix = "thc_tk_"
	TicketLen    = 50

	// TicketHashLabel opens what a ticket's hash covers, followed by one
	// zero byte.
	TicketHashLabel = "thehappie-ticket/v1/secret"

	ticketBytes = 32
)

// The lives, sizes and rates of a ticketed act.
const (
	// TicketLifetime is how long a ticket may wait for its redeem.
	TicketLifetime = 2 * time.Minute
	// TicketRedeemTimeout is how long Client.RedeemTicket waits.
	TicketRedeemTimeout = 3 * time.Second
	// TicketRedeemBodyLimit is the redeem's body limit.
	TicketRedeemBodyLimit = 4 << 10
	// TicketRedeemsPerSecond is the most redeems one app makes a second,
	// apart from its 50 requests; over it, a signed rate_limited, and the
	// ticket is not spent.
	TicketRedeemsPerSecond = 10
	// SignInStatementLifetime is a statement's exp after its iat, and
	// MaxSignInStatement its longest text, in characters.
	SignInStatementLifetime = time.Minute
	MaxSignInStatement      = 1024
)

// ErrTicket is the one refusal of a ticket's text, whatever is wrong with
// it.
var ErrTicket = errors.New("contract: not a valid ticket")

// ParsedTicket is a ticket that passed ParseTicket: its hash, and no byte of
// the ticket. It is comparable, so an app keeps what became of a spent ticket
// in a map by it. Nothing prints or logs the hash (it stands for the ticket
// in the app's memory and in id.'s statement); Hash gives it. The hash is
// behind a pointer (a unique.Handle), so that no struct that holds a
// ParsedTicket prints it either, not even in an unexported field, where fmt
// calls no method.
type ParsedTicket struct{ hash unique.Handle[string] }

// Hash is the ticket's hash (TicketHash of its 32 bytes), "" for the zero
// ParsedTicket.
func (t ParsedTicket) Hash() string {
	if t == (ParsedTicket{}) {
		return ""
	}
	return t.hash.Value()
}

// String names no byte of the ticket or its hash.
func (t ParsedTicket) String() string { return TicketPrefix + Ellipsis }

// GoString is String, for %#v.
func (t ParsedTicket) GoString() string { return t.String() }

// Format prints String in every verb of fmt.
func (t ParsedTicket) Format(f fmt.State, verb rune) { formatAs(f, verb, t.String()) }

// LogValue is String.
func (t ParsedTicket) LogValue() slog.Value { return slog.StringValue(t.String()) }

// ParseTicket checks the text of a ticket, with no trimming, case folding or
// percent-decoding, and gives its hash, never its bytes: exactly 50 bytes,
// "thc_tk_", then 43 characters of [A-Za-z0-9_-] that are the one spelling of
// 32 bytes. Anything else is ErrTicket, which never repeats the text. No API
// token passes (64 characters), and no ticket passes as one.
func ParseTicket(s string) (ParsedTicket, error) {
	if len(s) != TicketLen || s[:len(TicketPrefix)] != TicketPrefix {
		return ParsedTicket{}, ErrTicket
	}
	secret := s[len(TicketPrefix):]
	for i := 0; i < len(secret); i++ {
		// The decoder below would skip a line break.
		if b64urlValue(secret[i]) < 0 {
			return ParsedTicket{}, ErrTicket
		}
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(secret)
	if err != nil || len(raw) != ticketBytes {
		return ParsedTicket{}, ErrTicket
	}
	var b [ticketBytes]byte
	copy(b[:], raw)
	clear(raw)
	t := ParsedTicket{hash: unique.Make(TicketHash(b))}
	clear(b[:])
	return t, nil
}

// TicketHash is a ticket's hash: the lowercase hex SHA-256 of
// TicketHashLabel, one zero byte and the ticket's 32 bytes, never its 43
// characters.
func TicketHash(secret [32]byte) string {
	h := sha256.New()
	h.Write([]byte(TicketHashLabel))
	h.Write([]byte{0})
	h.Write(secret[:])
	return hex.EncodeToString(h.Sum(nil))
}

// ---------------------------------------------------------------------------
// The acts
// ---------------------------------------------------------------------------

// The ticket acts of Mailie, and of the reference app.
const (
	TicketMailboxAdd             = "mailbox.add"
	TicketMailboxPassword        = "mailbox.password" //nolint:gosec // G101: an act's name
	TicketMailboxLinkStart       = "mailbox.link_start"
	TicketMailboxLinkFinish      = "mailbox.link_finish"
	TicketMailboxAuthorizeStart  = "mailbox.authorize_start"
	TicketMailboxAuthorizeFinish = "mailbox.authorize_finish"
)

// What an act asks of the person's sign-in. Whatever the act, the app also
// asks that it came after the person's last sign-out everywhere.
const (
	// SignInRecent: at most 10 minutes old.
	SignInRecent = "recent"
	// SignInAny: any.
	SignInAny = "any"
	// SignInApp: the app decides (a finish that brings a code needs a
	// recent one, a finish that brings a refusal does not).
	SignInApp = "app"
)

// TicketAct is one act a ticket is good for.
type TicketAct struct {
	Name string
	// Item says that the act names an item: item_id is set, and otherwise
	// null.
	Item bool
	// Roles are the roles the platform takes at the redeem. The console
	// before it, and the app after it, ask more.
	Roles []string
	// SignIn is SignInRecent, SignInAny or SignInApp.
	SignIn string
}

var (
	ownersAndAdmins = []string{RoleOwner, RoleAdmin}
	everyRole       = []string{RoleOwner, RoleAdmin, RoleMember}
)

var mailieTicketActs = []TicketAct{
	{TicketMailboxAdd, false, ownersAndAdmins, SignInRecent},
	{TicketMailboxPassword, true, everyRole, SignInRecent},
	{TicketMailboxLinkStart, false, ownersAndAdmins, SignInRecent},
	{TicketMailboxLinkFinish, true, ownersAndAdmins, SignInApp},
	{TicketMailboxAuthorizeStart, true, everyRole, SignInAny},
	{TicketMailboxAuthorizeFinish, true, everyRole, SignInAny},
}

func ticketActsOf(app string) []TicketAct {
	if app == "mailie" || app == ReferenceApp {
		return mailieTicketActs
	}
	return nil
}

// TicketActs are app's ticket acts, a closed list: Mailie's six, the same six
// for the reference app, and none for any other. It returns a copy.
func TicketActs(app string) []TicketAct {
	acts := slices.Clone(ticketActsOf(app))
	for i := range acts {
		acts[i].Roles = slices.Clone(acts[i].Roles)
	}
	return acts
}

// TicketActOf is app's ticket act of that name, and whether it has one.
func TicketActOf(app, act string) (TicketAct, bool) {
	for _, a := range TicketActs(app) {
		if a.Name == act {
			return a, true
		}
	}
	return TicketAct{}, false
}

// ticketActNamed is the ticket act of that name, whichever app has it: a name
// means one act.
func ticketActNamed(act string) (TicketAct, bool) {
	for _, a := range mailieTicketActs {
		if a.Name == act {
			return a, true
		}
	}
	return TicketAct{}, false
}

// checkTicketTarget checks an act, a workspace and an item together.
func checkTicketTarget(act, ws string, item *string) error {
	a, ok := ticketActNamed(act)
	switch {
	case !ok:
		return invalid("act")
	case !ValidUUID(ws):
		return invalid("workspace_id")
	case a.Item != (item != nil):
		return invalid("item_id is null exactly where the act names no item")
	case item != nil && !ValidItemID(*item):
		return invalid("item_id")
	}
	return nil
}

func sameItem(a, b *string) bool { return a == nil && b == nil || a != nil && b != nil && *a == *b }

func itemText(item *string) string {
	if item == nil {
		return "null"
	}
	return fmt.Sprintf("%q", *item)
}

func itemAttr(item *string) slog.Attr {
	if item == nil {
		return slog.Any("item_id", nil)
	}
	return slog.String("item_id", *item)
}

// ---------------------------------------------------------------------------
// The redeem
// ---------------------------------------------------------------------------

// TicketRedeem is the redeem's body: POST /contract/v1/tickets/redeem. Act,
// WorkspaceID and ItemID are what the app itself is about to do, from the
// route called and its body. It prints and logs without its ticket.
//
// Held by value in an unexported field of another struct, where fmt calls no
// method, it prints whole, its ticket included:
// hold a pointer to it there, as with a Client. A verb a pointer does not
// take, such as %s, still prints what it points to, so an app prints such a
// struct with %v or not at all.
type TicketRedeem struct {
	Ticket      string  `json:"ticket"`
	Act         string  `json:"act"`
	WorkspaceID string  `json:"workspace_id"`
	ItemID      *string `json:"item_id"`
}

// UnmarshalJSON reads the body as the platform reads what an app sends
// (DecodeStrict): exactly its four members, only item_id null. Any failure is
// ErrInvalid, and never carries the ticket.
func (r *TicketRedeem) UnmarshalJSON(b []byte) error {
	type wire TicketRedeem
	var w wire
	if err := decodeExact(b, &w, "ticket redeem"); err != nil {
		return err
	}
	*r = TicketRedeem(w)
	return nil
}

// Validate checks a redeem's body: a ticket (ParseTicket), a ticket act, a
// workspace, and an item exactly where the act names one.
func (r TicketRedeem) Validate() error {
	if _, err := ParseTicket(r.Ticket); err != nil {
		return invalid("ticket")
	}
	return checkTicketTarget(r.Act, r.WorkspaceID, r.ItemID)
}

// ValidateFor is Validate, and that the act is one of app's: another is the
// platform's signed invalid_request.
func (r TicketRedeem) ValidateFor(app string) error {
	if err := r.Validate(); err != nil {
		return err
	}
	if _, ok := TicketActOf(app, r.Act); !ok {
		return invalid("act is not the app's")
	}
	return nil
}

// String leaves the ticket out.
func (r TicketRedeem) String() string {
	return fmt.Sprintf("contract.TicketRedeem{Act: %q, WorkspaceID: %q, ItemID: %s}", r.Act, r.WorkspaceID, itemText(r.ItemID))
}

// GoString is String, for %#v.
func (r TicketRedeem) GoString() string { return r.String() }

// Format prints String in every verb of fmt.
func (r TicketRedeem) Format(f fmt.State, verb rune) { formatAs(f, verb, r.String()) }

// LogValue leaves the ticket out of a structured log. slog calls it only on
// the value logged itself: an app never logs a struct that holds one through
// a JSON handler.
func (r TicketRedeem) LogValue() slog.Value {
	return slog.GroupValue(slog.String("act", r.Act), slog.String("workspace_id", r.WorkspaceID), itemAttr(r.ItemID))
}

// The answer to a redeem.
const (
	TicketAnswerV    = 1
	TicketAnswerType = "ticket"
)

// TicketAnswer is the platform's signed answer to a redeem: who the person
// is, the version of their account document to apply before judging them, and
// id.'s statement of when they last signed in, which the app checks
// (ReadSignInStatement). It prints and logs without the statement.
//
// Held by value in an unexported field of another struct, where fmt calls no
// method, it prints whole, its statement included:
// hold a pointer to it there, as with a Client. A verb a pointer does not
// take, such as %s, still prints what it points to, so an app prints such a
// struct with %v or not at all.
type TicketAnswer struct {
	V    int    `json:"v"`
	Type string `json:"type"`
	// App, Act, WorkspaceID and ItemID repeat the caller and what it sent;
	// Client.RedeemTicket compares them.
	App         string  `json:"app"`
	Act         string  `json:"act"`
	WorkspaceID string  `json:"workspace_id"`
	ItemID      *string `json:"item_id"`
	Sub         string  `json:"sub"`
	// Generation and DocVersion are the person's account document, published
	// at the redeem.
	Generation string `json:"generation"`
	DocVersion int64  `json:"doc_version"`
	Statement  string `json:"statement"`
}

// UnmarshalJSON reads an answer as an app reads what the platform sends: one
// well-formed JSON object, members it does not know ignored, a member
// counted only as exactly named, every member present, and only item_id
// null. Validate is the reader's next step.
func (a *TicketAnswer) UnmarshalJSON(b []byte) error {
	type wire TicketAnswer
	var w wire
	if err := decodeSent(b, &w, "ticket answer"); err != nil {
		return err
	}
	*a = TicketAnswer(w)
	return nil
}

// Validate checks every member of an answer. An unknown v, type or act is
// refused. It does not read the statement.
func (a TicketAnswer) Validate() error {
	if _, ok := TicketActOf(a.App, a.Act); !ok {
		return invalid("act is not the app's")
	}
	switch {
	case a.V != TicketAnswerV:
		return invalid("v")
	case a.Type != TicketAnswerType:
		return invalid("type")
	case !ValidUUID(a.Sub):
		return invalid("sub")
	case !ValidUUID(a.Generation):
		return invalid("generation")
	case a.DocVersion < 1 || a.DocVersion > MaxSafeInteger:
		return invalid("doc_version")
	case a.Statement == "" || len(a.Statement) > MaxSignInStatement:
		return invalid("statement")
	}
	return checkTicketTarget(a.Act, a.WorkspaceID, a.ItemID)
}

// String leaves the statement out.
func (a TicketAnswer) String() string {
	return fmt.Sprintf("contract.TicketAnswer{App: %q, Act: %q, WorkspaceID: %q, ItemID: %s, Sub: %q, DocVersion: %d}",
		a.App, a.Act, a.WorkspaceID, itemText(a.ItemID), a.Sub, a.DocVersion)
}

// GoString is String, for %#v.
func (a TicketAnswer) GoString() string { return a.String() }

// Format prints String in every verb of fmt.
func (a TicketAnswer) Format(f fmt.State, verb rune) { formatAs(f, verb, a.String()) }

// LogValue leaves the statement out of a structured log, as TicketRedeem's
// leaves the ticket out.
func (a TicketAnswer) LogValue() slog.Value {
	return slog.GroupValue(slog.String("act", a.Act), slog.String("workspace_id", a.WorkspaceID), itemAttr(a.ItemID), slog.String("sub", a.Sub),
		slog.Int64("doc_version", a.DocVersion))
}

// ticketRedeemTimeout is the bound RedeemTicket applies; the package's tests
// shorten it.
var ticketRedeemTimeout = TicketRedeemTimeout

// RedeemTicket spends a ticket: POST /contract/v1/tickets/redeem. It refuses,
// before it sends anything, a body that fails ValidateFor the app. It waits
// TicketRedeemTimeout, or less under an earlier deadline of ctx, follows no
// redirect whatever HTTP says, and sends the ticket once: a redeem has no key
// that would make a second one safe, so after any error the page gets a new
// ticket, and the app never calls this again with the same one.
//
// What it returns, and what the app tells the page:
//   - a *Refusal not_found, the only answer about the ticket itself:
//     ticket_refused;
//   - any other *Refusal, and any other error: try_again. ErrUnverified (an
//     answer that is unsigned, does not verify, is not valid, or repeats
//     another app, act, workspace or item than the ones sent), invalid_request
//     and replay also alert the app's operator;
//   - an answer: the app checks its statement next (ReadSignInStatement).
//
// No error carries the ticket.
func (c *Client) RedeemTicket(ctx context.Context, r TicketRedeem) (TicketAnswer, error) {
	if err := r.ValidateFor(c.App); err != nil {
		return TicketAnswer{}, err
	}
	body, err := marshalPlain(r)
	if err != nil {
		return TicketAnswer{}, invalid("ticket redeem")
	}
	once, hc := *c, *defaultHTTP
	if c.HTTP != nil {
		hc = *c.HTTP
	}
	// A 307 or a 308 would send the ticket on.
	hc.CheckRedirect = defaultHTTP.CheckRedirect
	once.HTTP = &hc
	// Only a status other than 200 is a refusal: a member the app does not
	// know is ignored, one called code among them.
	status, answer, _, err := once.doSigned(ctx, ticketRedeemTimeout, http.MethodPost, "/contract/v1/tickets/redeem", body)
	if err != nil {
		return TicketAnswer{}, err
	}
	if status != http.StatusOK {
		var refusal Error
		if json.Unmarshal(answer, &refusal) == nil && refusal.Code != "" {
			return TicketAnswer{}, &Refusal{Status: status, Code: refusal.Code, Message: refusal.Message}
		}
		return TicketAnswer{}, fmt.Errorf("%w: status %d", ErrUnverified, status)
	}
	var a TicketAnswer
	if err := json.Unmarshal(answer, &a); err != nil {
		return TicketAnswer{}, fmt.Errorf("%w: %w", ErrUnverified, err)
	}
	if err := a.Validate(); err != nil {
		return TicketAnswer{}, fmt.Errorf("%w: %w", ErrUnverified, err)
	}
	if a.App != c.App || a.Act != r.Act || a.WorkspaceID != r.WorkspaceID || !sameItem(a.ItemID, r.ItemID) {
		return TicketAnswer{}, fmt.Errorf("%w: the answer is another redeem's", ErrUnverified)
	}
	return a, nil
}

// ---------------------------------------------------------------------------
// id.'s statement
// ---------------------------------------------------------------------------

// SignInStatementType is the type (typ) of the statement's header, which
// keeps it apart from an ID token, signed under the same key: whoever checks
// one refuses the other.
const SignInStatementType = "thehappie-signin+jwt"

// ErrSignInStatement means a statement's signature held and a claim is not
// what the app asks for. Which claim is in the error, never its value.
var ErrSignInStatement = errors.New("contract: the sign-in statement is refused")

// SignInStatement is what id. says of a person's sign-in for one redeem of
// one app: a compact JWS (jose.Sign, SignInStatementType) of exactly these
// claims, read strictly; a new claim needs a new type. It prints and logs
// its audience alone.
//
// Held by value in an unexported field of another struct, where fmt calls no
// method, it prints whole, its ticket's hash included:
// hold a pointer to it there, as with a Client. A verb a pointer does not
// take, such as %s, still prints what it points to, so an app prints such a
// struct with %v or not at all.
type SignInStatement struct {
	// Iss is id.'s issuer, and Aud the app's client id at id.
	Iss string `json:"iss"`
	Aud string `json:"aud"`
	Sub string `json:"sub"`
	// AuthTime is when the person last signed in at id., in whole seconds.
	AuthTime int64 `json:"auth_time"`
	// TicketHash is the ticket's hash (TicketHash).
	TicketHash string `json:"ticket_hash"`
	// Iat is when id. signed it, and Exp Iat plus SignInStatementLifetime, in
	// whole seconds.
	Iat int64 `json:"iat"`
	Exp int64 `json:"exp"`
	// JTI is 16 random bytes in unpadded base64url.
	JTI string `json:"jti"`
}

var (
	ticketHashRE = regexp.MustCompile(`^[0-9a-f]{64}$`)
	jtiRE        = regexp.MustCompile(`^[A-Za-z0-9_-]{21}[AQgw]$`)
)

// Validate checks the claims alone, as id. does before it signs and an app
// before it compares them: an issuer, an audience, a sub, a ticket's hash, a
// jti, times that are whole seconds after 1970, an auth_time not after iat,
// and an exp exactly SignInStatementLifetime after it.
func (s SignInStatement) Validate() error {
	switch {
	case s.Iss == "":
		return refuseStatement("iss")
	case s.Aud == "":
		return refuseStatement("aud")
	case !ValidUUID(s.Sub):
		return refuseStatement("sub")
	case !ticketHashRE.MatchString(s.TicketHash):
		return refuseStatement("ticket_hash")
	case !jtiRE.MatchString(s.JTI):
		return refuseStatement("jti")
	case s.AuthTime < 1 || s.AuthTime > MaxSafeInteger:
		return refuseStatement("auth_time")
	case s.Iat < 1 || s.Iat > MaxSafeInteger:
		return refuseStatement("iat")
	case s.Exp != s.Iat+int64(SignInStatementLifetime/time.Second):
		return refuseStatement("exp is not a minute after iat")
	case s.AuthTime > s.Iat:
		return refuseStatement("auth_time is after iat")
	}
	return nil
}

func refuseStatement(what string) error { return fmt.Errorf("%w: %s", ErrSignInStatement, what) }

// String names the audience alone.
func (s SignInStatement) String() string {
	return fmt.Sprintf("contract.SignInStatement{Aud: %q}", s.Aud)
}

// GoString is String, for %#v.
func (s SignInStatement) GoString() string { return s.String() }

// Format prints String in every verb of fmt.
func (s SignInStatement) Format(f fmt.State, verb rune) { formatAs(f, verb, s.String()) }

// LogValue is the audience alone.
func (s SignInStatement) LogValue() slog.Value {
	return slog.GroupValue(slog.String("aud", s.Aud))
}

// SignInCheck is what an app holds a statement to: id.'s issuer and its own
// client id there, from its configuration; the sub of the platform's answer;
// and the hash of the ticket it holds (ParsedTicket.Hash).
type SignInCheck struct {
	Issuer     string
	Audience   string
	Sub        string
	TicketHash string
}

// ReadSignInStatement checks the statement of a redeem's answer, at the
// moment now of the app's clock when the answer arrived, and returns its
// claims:
//  1. at most MaxSignInStatement characters, the header exactly id.'s with
//     SignInStatementType, and the signature, under a key of id.'s published
//     set (keys). Its refusals are package jose's; jose.ErrKeySetUnread alone
//     means that the set was never read;
//  2. the claims, exactly SignInStatement's, each once and none more, and of
//     their shape (Validate);
//  3. iss, aud, sub and ticket_hash equal to want's;
//  4. iat at most a minute from now, before or after, and now not past exp.
//
// A refusal of a claim is ErrSignInStatement. The app then judges AuthTime
// for its act, in the transaction that writes. A statement is for its ticket
// alone, which is spent, so the app keeps none.
func ReadSignInStatement(ctx context.Context, keys *jose.KeyCache, statement string, want SignInCheck, now time.Time) (SignInStatement, error) {
	if len(statement) > MaxSignInStatement {
		return SignInStatement{}, fmt.Errorf("%w: a statement longer than %d characters", jose.ErrMalformed, MaxSignInStatement)
	}
	payload, err := keys.Payload(ctx, statement, SignInStatementType)
	if err != nil {
		return SignInStatement{}, err
	}
	var s SignInStatement
	if decodeExact(payload, &s, "statement") != nil {
		return SignInStatement{}, refuseStatement("not exactly its claims")
	}
	if err := s.Validate(); err != nil {
		return SignInStatement{}, err
	}
	iat, exp := time.Unix(s.Iat, 0), time.Unix(s.Exp, 0)
	switch {
	case s.Iss != want.Issuer:
		err = refuseStatement("iss is not id.")
	case s.Aud != want.Audience:
		err = refuseStatement("aud is not this app")
	case s.Sub != want.Sub:
		err = refuseStatement("sub is not the answer's")
	case s.TicketHash != want.TicketHash:
		err = refuseStatement("ticket_hash is not the ticket's")
	case iat.After(now.Add(SignInStatementLifetime)) || iat.Before(now.Add(-SignInStatementLifetime)):
		err = refuseStatement("iat is not within a minute")
	case now.After(exp):
		err = refuseStatement("past exp")
	}
	if err != nil {
		return SignInStatement{}, err
	}
	return s, nil
}
