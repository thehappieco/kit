package contract

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Between the console's page and an app (SPEC section 11.25): the page's
// three requests, POST {prefix}{act}, {prefix}status and {prefix}stop, and
// the app's one answer to each. The page's code is the console's own; the
// kit holds the shape for the app's side and for the vectors.

// The sizes and lives of a call.
const (
	// TicketCallBodyLimit is the limit of an act's body, and
	// TicketReadBodyLimit that of a read's or a stop's.
	TicketCallBodyLimit = 64 << 10
	TicketReadBodyLimit = 4 << 10
	// TicketOutcomeLimit is the limit of the app's answer.
	TicketOutcomeLimit = 64 << 10
	// TicketOutcomeLifetime is how long, after its call ends, a spent ticket
	// still reads what became of it.
	TicketOutcomeLifetime = 10 * time.Minute

	// MaxTicketStartURL is the longest address a start answers, in
	// characters.
	MaxTicketStartURL = 4096
)

// TicketCall is an act's body, taken apart by ReadTicketCall: the workspace
// and the item, and through Ticket and Form the two that hold secrets. It
// prints and logs its workspace and item alone, and neither the ticket nor
// the form is a JSON member. Both are behind pointers, so that no struct that
// holds a TicketCall prints them either, not even in an unexported field,
// where fmt calls no method.
type TicketCall struct {
	WorkspaceID string  `json:"workspace_id"`
	ItemID      *string `json:"item_id"`
	// Pointers to strings: fmt prints the address of one, and what a pointer
	// to a struct or a slice points to under some verbs.
	ticket, form *string
}

// Ticket is the call's ticket, as the page sent it, for the redeem.
func (c TicketCall) Ticket() string {
	if c.ticket == nil {
		return ""
	}
	return *c.ticket
}

// Form is one JSON object of the form's own members as they came, which the
// app reads strictly itself (DecodeStrict), and which may hold a password. It
// returns a copy.
func (c TicketCall) Form() json.RawMessage {
	if c.form == nil {
		return nil
	}
	return json.RawMessage(*c.form)
}

// ReadTicketCall reads the body of a call of act: one JSON object of at most
// TicketCallBodyLimit, of valid UTF-8 and with no member twice at any depth,
// the form's included, since the app could see neither in the form it is
// given; with ticket, workspace_id and item_id each present under its exact
// name, the ticket's grammar (ParseTicket), and an item exactly where the act
// names one. Every other member is the form's, unread. Any failure is
// ErrInvalid, invalid_request to the page, and never carries a value.
func ReadTicketCall(act string, body []byte) (TicketCall, error) {
	if len(body) > TicketCallBodyLimit {
		return TicketCall{}, invalid("the call is over %d bytes", TicketCallBodyLimit)
	}
	if !wellFormed(body) {
		return TicketCall{}, invalid("the call is not one well-formed JSON value, or has a member twice")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return TicketCall{}, invalid("the call is not an object")
	}
	var c TicketCall
	var ticket string
	members := map[string]any{"ticket": &ticket, "workspace_id": &c.WorkspaceID, "item_id": &c.ItemID}
	form := bytes.NewBufferString("{")
	for dec.More() {
		tok, err := dec.Token()
		name, ok := tok.(string)
		var value json.RawMessage
		if err != nil || !ok || dec.Decode(&value) != nil {
			return TicketCall{}, invalid("the call")
		}
		if dst, ok := members[name]; ok {
			if name != "item_id" && string(value) == "null" || json.Unmarshal(value, dst) != nil {
				return TicketCall{}, invalid("%s", name)
			}
			delete(members, name)
			continue
		}
		key, err := marshalPlain(name)
		if err != nil {
			return TicketCall{}, invalid("the call")
		}
		if form.Len() > 1 {
			form.WriteByte(',')
		}
		form.Write(key)
		form.WriteByte(':')
		form.Write(value)
	}
	form.WriteByte('}')
	if len(members) != 0 {
		return TicketCall{}, invalid("ticket, workspace_id and item_id are always there")
	}
	if _, err := ParseTicket(ticket); err != nil {
		return TicketCall{}, invalid("ticket")
	}
	if err := checkTicketTarget(act, c.WorkspaceID, c.ItemID); err != nil {
		return TicketCall{}, err
	}
	whole := form.String()
	c.ticket, c.form = &ticket, &whole
	return c, nil
}

// String leaves the ticket and the form out.
func (c TicketCall) String() string {
	return fmt.Sprintf("contract.TicketCall{WorkspaceID: %q, ItemID: %s}", c.WorkspaceID, itemText(c.ItemID))
}

// GoString is String, for %#v.
func (c TicketCall) GoString() string { return c.String() }

// Format prints String in every verb of fmt.
func (c TicketCall) Format(f fmt.State, verb rune) { formatAs(f, verb, c.String()) }

// LogValue leaves the ticket and the form out of a structured log.
func (c TicketCall) LogValue() slog.Value {
	return slog.GroupValue(slog.String("workspace_id", c.WorkspaceID), itemAttr(c.ItemID))
}

// TicketRead is the body of a read (status) and of a stop: the spent ticket
// of the call it speaks of, and nothing else. It prints and logs nothing of
// it.
//
// Held by value in an unexported field of another struct, where fmt calls no
// method, it prints whole, its ticket included:
// hold a pointer to it there, as with a Client. A verb a pointer does not
// take, such as %s, still prints what it points to, so an app prints such a
// struct with %v or not at all.
type TicketRead struct {
	Ticket string `json:"ticket"`
}

// UnmarshalJSON reads the body strictly: exactly its one member, a string.
// Any failure is ErrInvalid, and never carries the ticket.
func (r *TicketRead) UnmarshalJSON(b []byte) error {
	type wire TicketRead
	var w wire
	if err := decodeExact(b, &w, "ticket read"); err != nil {
		return err
	}
	*r = TicketRead(w)
	return nil
}

// Validate checks the ticket's grammar.
func (r TicketRead) Validate() error {
	if _, err := ParseTicket(r.Ticket); err != nil {
		return invalid("ticket")
	}
	return nil
}

// String leaves the ticket out.
func (r TicketRead) String() string { return "contract.TicketRead{}" }

// GoString is String, for %#v.
func (r TicketRead) GoString() string { return r.String() }

// Format prints String in every verb of fmt.
func (r TicketRead) Format(f fmt.State, verb rune) { formatAs(f, verb, r.String()) }

// LogValue leaves the ticket out of a structured log.
func (r TicketRead) LogValue() slog.Value { return slog.StringValue(r.String()) }

// ---------------------------------------------------------------------------
// The app's answer
// ---------------------------------------------------------------------------

// The states of a call.
const (
	TicketRunning = "running"
	TicketDone    = "done"
	TicketRefused = "refused"
	// TicketUnknown: the app holds no note of the ticket (code null), or a
	// read or a stop was itself refused (its code says why).
	TicketUnknown = "unknown"
)

var ticketStates = []string{TicketRunning, TicketDone, TicketRefused, TicketUnknown}

// TicketStates are the states of a call. It returns a copy.
func TicketStates() []string { return slices.Clone(ticketStates) }

// The words an app answers the page with, beside the contract's own codes.
const (
	CodeTicketRefused   = "ticket_refused"
	CodeTryAgain        = "try_again"
	CodeReauthRequired  = "reauth_required"
	CodeNotOpen         = "not_open"
	CodeAccountInactive = "account_inactive"
	CodeNoAccountKey    = "no_account_key"
	CodeStopped         = "stopped"
	CodeAppFailed       = "app_failed"

	CodeLoginRefused    = "login_refused"
	CodeConsentDeclined = "consent_declined"
	CodeScopeMissing    = "scope_missing"
	CodeMailboxRefused  = "mailbox_refused"
	CodeUnproved        = "unproved"
	CodeNoAddress       = "no_address"
	CodeLinkEnded       = "link_ended"
	CodeReturnMissing   = "return_missing"
)

// ticketCode is one word: the acts that answer it (nil for every act), and
// whether the app holds no note of a ticket it answers so, before it notes
// one or on dropping it, so that no read says that its call was refused with
// it. ticketCodes is the one table of the words and their acts.
type ticketCode struct {
	code    string
	acts    []string
	unnoted bool
}

var (
	bothStarts   = []string{TicketMailboxLinkStart, TicketMailboxAuthorizeStart}
	bothFinishes = []string{TicketMailboxLinkFinish, TicketMailboxAuthorizeFinish}
	bothPlain    = []string{TicketMailboxAdd, TicketMailboxPassword}
	placeActs    = []string{TicketMailboxAdd, TicketMailboxLinkStart, TicketMailboxLinkFinish, TicketMailboxAuthorizeStart, TicketMailboxAuthorizeFinish}
)

var ticketCodes = []ticketCode{
	{code: CodeTicketRefused, unnoted: true},
	{code: CodeTryAgain},
	{code: CodeMembershipsBehind},
	{code: CodeMembershipsUnconfirmed},
	{code: CodeReauthRequired},
	{code: CodeRateLimited},
	{code: CodeInvalid, unnoted: true},
	{code: CodeNotOpen},
	{code: CodeAccountInactive},
	{code: CodeNoAccountKey},
	{code: CodeStopped},
	{code: CodeAppFailed},
	// The contract's own, with a command's meanings.
	{code: CodeNotAuthorized},
	{code: CodeNotFound},
	{code: CodeStateChanged},
	{code: CodeTeamClosed},
	{code: CodeTeamWithheld},
	{code: CodeWorkspaceBusy},
	// Mailie's.
	{code: CodeLoginRefused, acts: bothPlain},
	{code: CodeConnectFailed, acts: []string{TicketMailboxAdd, TicketMailboxPassword, TicketMailboxLinkFinish, TicketMailboxAuthorizeFinish}},
	{code: CodeInvalidValue, acts: []string{TicketMailboxAdd, TicketMailboxPassword, TicketMailboxLinkStart}},
	{code: CodeAlreadyAdded, acts: []string{TicketMailboxAdd, TicketMailboxLinkFinish}},
	{code: CodeNotCurrentText, acts: []string{TicketMailboxAdd, TicketMailboxLinkStart, TicketMailboxLinkFinish}},
	{code: CodeCapacityReached, acts: placeActs},
	{code: CodeStoragePaused, acts: placeActs},
	{code: CodeOperatorOff, acts: []string{TicketMailboxLinkStart, TicketMailboxLinkFinish, TicketMailboxAuthorizeStart, TicketMailboxAuthorizeFinish}},
	{code: CodeConsentDeclined, acts: bothFinishes},
	{code: CodeScopeMissing, acts: bothFinishes},
	{code: CodeMailboxRefused, acts: bothFinishes},
	{code: CodeUnproved, acts: bothFinishes},
	{code: CodeNoAddress, acts: []string{TicketMailboxLinkFinish}},
	{code: CodeLinkEnded, acts: bothFinishes},
	{code: CodeReturnMissing, acts: bothFinishes, unnoted: true},
}

// TicketCodes are the words an app answers the page with, a closed list for
// the app; the page draws one it does not know as a refusal it has no words
// for. It returns a new slice.
func TicketCodes() []string {
	out := make([]string, 0, len(ticketCodes))
	for _, c := range ticketCodes {
		out = append(out, c.code)
	}
	return out
}

func ticketCodeOf(code string) (ticketCode, bool) {
	for _, c := range ticketCodes {
		if c.code == code {
			return c, true
		}
	}
	return ticketCode{}, false
}

// TicketCodeStatus is the HTTP status of an answer whose code is code, ""
// for none, whatever its state: 400 for invalid_request, 404 for not_open,
// 429 for rate_limited, and 200 for every other. The page reads the body,
// never the status alone.
func TicketCodeStatus(code string) int {
	switch code {
	case CodeInvalid:
		return http.StatusBadRequest
	case CodeNotOpen:
		return http.StatusNotFound
	case CodeRateLimited:
		return http.StatusTooManyRequests
	}
	return http.StatusOK
}

// TicketCodeResends reports whether the page asks for a new ticket and sends
// the act again by itself, once per click: on ticket_refused, try_again and
// memberships_behind alone. An app answers one of them only while it has
// written nothing and started nothing at a provider.
func TicketCodeResends(code string) bool {
	return code == CodeTicketRefused || code == CodeTryAgain || code == CodeMembershipsBehind
}

// TicketOutcome is the app's answer to an act, a read or a stop. Every member
// is always written, null for none. It prints and logs without its data,
// which may hold a provider's address.
//
// Held by value in an unexported field of another struct, where fmt calls no
// method, it prints whole, its data included:
// hold a pointer to it there, as with a Client. A verb a pointer does not
// take, such as %s, still prints what it points to, so an app prints such a
// struct with %v or not at all.
type TicketOutcome struct {
	State string `json:"state"`
	// ItemID is, on done, the item the call made or changed.
	ItemID *string `json:"item_id"`
	// StateSeq is, on done, the seq at which the app's section and its
	// snapshot show it; null for a start.
	StateSeq *int64 `json:"state_seq"`
	// Code is, on refused, a word of TicketCodes; on unknown, null, or why a
	// read or a stop was itself refused.
	Code *string `json:"code"`
	// RetryAfter is 1 to 3600 whole seconds: always with rate_limited, and
	// possible with try_again, memberships_behind and
	// memberships_unconfirmed.
	RetryAfter *int64 `json:"retry_after"`
	// Data is one object of the act's own, or nil for null. Of the acts of
	// this release only a start that is done has one, a TicketStart.
	Data json.RawMessage `json:"data"`
}

// UnmarshalJSON reads an answer as the page reads it: every member present
// under its exact name, one it does not know ignored. Any failure is
// ErrInvalid.
func (o *TicketOutcome) UnmarshalJSON(b []byte) error {
	type wire TicketOutcome
	var w wire
	if err := decodeSent(b, &w, "ticket outcome"); err != nil {
		return err
	}
	if string(w.Data) == "null" {
		w.Data = nil
	}
	*o = TicketOutcome(w)
	return nil
}

// Validate checks what holds of every answer: a state, and beside it only
// what the state carries.
func (o TicketOutcome) Validate() error {
	if !oneOf(o.State, ticketStates) {
		return invalid("state")
	}
	done, refused := o.State == TicketDone, o.State == TicketRefused
	switch {
	case done != (o.ItemID != nil):
		return invalid("item_id is set exactly on done")
	case done && !ValidItemID(*o.ItemID):
		return invalid("item_id")
	case o.StateSeq != nil && (!done || *o.StateSeq < 1 || *o.StateSeq > MaxSafeInteger):
		return invalid("state_seq")
	case o.Code == nil && refused, o.Code != nil && !refused && o.State != TicketUnknown:
		return invalid("code is set on refused, and on unknown alone beside it")
	case o.Data != nil && (o.State == TicketUnknown || !isObject(o.Data)):
		return invalid("data is an object of the act's, or null, and null on unknown")
	}
	code := ""
	if o.Code != nil {
		code = *o.Code
		if _, ok := ticketCodeOf(code); !ok || o.State == TicketUnknown && !oneOf(code, []string{CodeRateLimited, CodeTryAgain, CodeInvalid}) {
			return invalid("code")
		}
	}
	switch {
	case o.RetryAfter == nil:
		if code == CodeRateLimited {
			return invalid("retry_after is always there with rate_limited")
		}
	case !oneOf(code, []string{CodeRateLimited, CodeTryAgain, CodeMembershipsBehind, CodeMembershipsUnconfirmed}), *o.RetryAfter < 1, *o.RetryAfter > 3600:
		return invalid("retry_after")
	}
	return nil
}

// ValidateFor is Validate, for the answer to a call of act: a done one
// carries the act's state_seq and data, and a refused one a word the act
// answers, whether or not it may still at that point of it, which is the
// app's to keep: a finish that took its link never answers reauth_required.
// An act is never refused as unknown, whose code is then null.
func (o TicketOutcome) ValidateFor(act string) error {
	if err := o.validateAct(act); err != nil {
		return err
	}
	if o.State == TicketUnknown && o.Code != nil {
		return invalid("an act that is refused is refused, not unknown")
	}
	return nil
}

// ValidateRead is Validate, for the answer to a read or a stop of a call of
// act: as ValidateFor, but unknown may carry why the read itself was refused,
// and refused, which always speaks of the call, never carries a word the app
// answers without a note of the ticket: invalid_request, return_missing and
// ticket_refused.
func (o TicketOutcome) ValidateRead(act string) error {
	if err := o.validateAct(act); err != nil {
		return err
	}
	if o.State == TicketRefused {
		if c, _ := ticketCodeOf(*o.Code); c.unnoted {
			return invalid("code: the app notes no ticket it answers so")
		}
	}
	return nil
}

func (o TicketOutcome) validateAct(act string) error {
	if _, ok := ticketActNamed(act); !ok {
		return invalid("act")
	}
	if err := o.Validate(); err != nil {
		return err
	}
	start := oneOf(act, bothStarts)
	switch o.State {
	case TicketRunning:
		if o.Data != nil {
			return invalid("data")
		}
	case TicketDone:
		if start != (o.StateSeq == nil) {
			return invalid("state_seq is null exactly for a start")
		}
		if !start {
			if o.Data != nil {
				return invalid("data")
			}
			return nil
		}
		var s TicketStart
		if o.Data == nil || json.Unmarshal(o.Data, &s) != nil || s.Validate() != nil {
			return invalid("data")
		}
	case TicketRefused:
		if o.Data != nil {
			return invalid("data")
		}
		if c, _ := ticketCodeOf(*o.Code); c.acts != nil && !oneOf(act, c.acts) {
			return invalid("code is not one of the act's")
		}
	}
	return nil
}

func isObject(raw []byte) bool {
	return wellFormed(raw) && strings.HasPrefix(strings.TrimLeft(string(raw), " \t\r\n"), "{")
}

// String leaves the data out.
func (o TicketOutcome) String() string {
	code := "null"
	if o.Code != nil {
		code = fmt.Sprintf("%q", *o.Code)
	}
	return fmt.Sprintf("contract.TicketOutcome{State: %q, ItemID: %s, Code: %s}", o.State, itemText(o.ItemID), code)
}

// GoString is String, for %#v.
func (o TicketOutcome) GoString() string { return o.String() }

// Format prints String in every verb of fmt.
func (o TicketOutcome) Format(f fmt.State, verb rune) { formatAs(f, verb, o.String()) }

// LogValue leaves the data out of a structured log.
func (o TicketOutcome) LogValue() slog.Value {
	attrs := []slog.Attr{slog.String("state", o.State), itemAttr(o.ItemID)}
	if o.Code != nil {
		attrs = append(attrs, slog.String("code", *o.Code))
	}
	return slog.GroupValue(attrs...)
}

// TicketStart is the data of a start that is done: the provider's page. The
// page goes there only when its host is the provider's it expects. It holds
// the link's state, and may hold the mailbox's address (login_hint), so it
// prints and logs nothing of it.
//
// Held by value in an unexported field of another struct, where fmt calls no
// method, it prints whole, its address included:
// hold a pointer to it there, as with a Client. A verb a pointer does not
// take, such as %s, still prints what it points to, so an app prints such a
// struct with %v or not at all.
type TicketStart struct {
	URL string `json:"url"`
}

// UnmarshalJSON reads the data as the page reads it: url present, a member it
// does not know ignored.
func (s *TicketStart) UnmarshalJSON(b []byte) error {
	type wire TicketStart
	var w wire
	if err := decodeSent(b, &w, "ticket start"); err != nil {
		return err
	}
	*s = TicketStart(w)
	return nil
}

// Validate checks the address: https, 1 to MaxTicketStartURL printable ASCII
// characters with no space, a host, no user information and no fragment; and
// no backslash, which a browser reads as a slash and others do not, so that
// two readers never see two hosts.
func (s TicketStart) Validate() error {
	if !strings.HasPrefix(s.URL, "https://") || len(s.URL) > MaxTicketStartURL ||
		strings.ContainsFunc(s.URL, func(r rune) bool { return r <= ' ' || r > '~' || r == '\\' || r == '#' }) {
		return invalid("url")
	}
	u, err := url.Parse(s.URL)
	if err != nil || u.Hostname() == "" || u.User != nil {
		return invalid("url")
	}
	return nil
}

// String leaves the address out.
func (s TicketStart) String() string { return "contract.TicketStart{}" }

// GoString is String, for %#v.
func (s TicketStart) GoString() string { return s.String() }

// Format prints String in every verb of fmt.
func (s TicketStart) Format(f fmt.State, verb rune) { formatAs(f, verb, s.String()) }

// LogValue leaves the address out of a structured log.
func (s TicketStart) LogValue() slog.Value { return slog.StringValue(s.String()) }
