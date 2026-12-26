package contracttest

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/thehappieco/kit/contract"
	"github.com/thehappieco/kit/jose"
)

// The platform's side of a ticketed act (SPEC section 11.25): the console,
// which gives a ticket for a person's act (GiveTicket), the redeem an app
// spends it with, and id., which signs the statement under a key of its own
// that the fake publishes at KeySetPath. Both keep what they keep in memory,
// as the platform does, on the fake's clock.

// CallTicketRedeem is POST /contract/v1/tickets/redeem, as Refuse, Corrupt,
// Hold and Lose name it.
const CallTicketRedeem = "ticket-redeem"

// Issuer is the fake id.'s issuer, and KeySetPath where its key set is read
// on the fake's own address.
const (
	Issuer     = "https://id.example.test"
	KeySetPath = "/.well-known/jwks.json"
)

const ticketsRedeem = "tickets/redeem"

// Audience is the client id at the fake id. of the app, as id. names them:
// mailie-app and wappie-app, and fakeproduct for the reference app.
func Audience(app string) string {
	if app == contract.ReferenceApp {
		return app
	}
	return app + "-app"
}

// Ticket is what the console's page asks a ticket for.
type Ticket struct {
	// App and Act name the act (contract.TicketActs), WorkspaceID where, and
	// ItemID its item, nil where the act names none.
	App, Act    string
	WorkspaceID string
	ItemID      *string
	// Sub is the person, and AuthTime when they last signed in at id., now
	// when zero, kept at microseconds as RevokeSessions keeps its time.
	Sub      string
	AuthTime time.Time
}

type heldTicket struct {
	Ticket
	expires time.Time
	// ended: the person's session at the console or at id. ended since.
	ended bool
}

// StatementFault is what CorruptStatement makes of a statement.
type StatementFault int

// The faults, and what refuses each (contract.ReadSignInStatement; the last,
// contract.Client.RedeemTicket).
const (
	// StatementAnotherKey signs under a key id. does not publish
	// (jose.ErrUnknownKey).
	StatementAnotherKey StatementFault = iota + 1
	// StatementForged names a key id. publishes and signs with another
	// (jose.ErrSignature).
	StatementForged
	// StatementIDToken signs the claims as an ID token (jose.ErrHeader).
	StatementIDToken
	// The next eight are refused with contract.ErrSignInStatement: a claim
	// more, another issuer, audience, person or ticket, one signed 61 s ago,
	// one signed 61 s ahead, and a sign-in after the signing.
	StatementExtraClaim
	StatementAnotherIssuer
	StatementAnotherAudience
	StatementAnotherSub
	StatementAnotherTicket
	StatementOld
	StatementAhead
	StatementAuthTimeAhead
	// AnswerAnotherTarget repeats another workspace beside a good statement
	// (contract.ErrUnverified).
	AnswerAnotherTarget
)

// ticketOffice is what the console and id. hold: the tickets, by hash, and
// id.'s keys, the last of which signs.
type ticketOffice struct {
	held map[string]*heldTicket
	keys []*jose.Key
	down bool
}

func (o *ticketOffice) open() error {
	k, err := jose.GenerateKey()
	o.held, o.keys = map[string]*heldTicket{}, []*jose.Key{k}
	return err
}

func (o *ticketOffice) drop() { clear(o.held) }

type ticketApp struct {
	// redeems is the app's own rate of redeems, and unsignedRedeems the one,
	// twice as high, that a redeem meets before its signature.
	redeems, unsignedRedeems redeemBucket
	statement                StatementFault
}

func newTicketApp(perSecond int) ticketApp {
	return ticketApp{redeems: redeemBucket{rate: float64(perSecond), left: float64(perSecond)}, unsignedRedeems: redeemBucket{rate: 2 * float64(perSecond), left: 2 * float64(perSecond)}}
}

// redeemBucket holds a second's worth of requests.
type redeemBucket struct {
	rate, left float64
	at         time.Time
}

// allowRedeem spends one of b's, filled at its rate.
func (p *Platform) allowRedeem(b *redeemBucket, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if since := now.Sub(b.at).Seconds(); since > 0 {
		b.left = min(b.rate, b.left+since*b.rate)
	}
	b.at = now
	if b.left < 1 {
		return false
	}
	b.left--
	return true
}

// isRedeem reports whether r is a redeem, told by its method and raw path.
func isRedeem(r *http.Request) bool {
	path, _, _ := strings.Cut(r.RequestURI, "?")
	return r.Method == http.MethodPost && path == "/contract/v1/"+ticketsRedeem
}

// GiveTicket gives a ticket as the console does for a page signed in as
// t.Sub, and returns its text. It refuses what the console refuses: an act
// that is not the app's, or an item where the act names none or none where it
// does (ErrInvalid); an account that is not active, not a member of the open
// workspace with a role the act takes, or not one the app follows
// (ErrUnknown). The ticket lives contract.TicketLifetime.
func (p *Platform) GiveTicket(t Ticket) (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	ticket := contract.TicketPrefix + base64.RawURLEncoding.EncodeToString(raw[:])
	if (contract.TicketRedeem{Ticket: ticket, Act: t.Act, WorkspaceID: t.WorkspaceID, ItemID: t.ItemID}).ValidateFor(t.App) != nil {
		return "", ErrInvalid
	}
	if t.ItemID != nil {
		item := *t.ItemID
		t.ItemID = &item
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	if t.AuthTime.IsZero() {
		t.AuthTime = now
	}
	t.AuthTime = atMicroseconds(t.AuthTime)
	held := &heldTicket{Ticket: t, expires: now.Add(contract.TicketLifetime)}
	if !p.mayActLocked(held) {
		return "", ErrUnknown
	}
	p.tickets.held[contract.TicketHash(raw)] = held
	return ticket, nil
}

// mayActLocked reads now what the ticket was given on: the session, the
// account, the membership and its role, and that the app follows the person.
func (p *Platform) mayActLocked(t *heldTicket) bool {
	st, a, ws := p.apps[t.App], p.accounts[t.Sub], p.workspaces[t.WorkspaceID]
	act, ok := contract.TicketActOf(t.App, t.Act)
	return ok && !t.ended && st != nil && st.follows[t.Sub] && a != nil && !a.disabled && (a.revokedAt == nil || a.revokedAt.Before(t.AuthTime)) &&
		ws != nil && !ws.closed && slices.Contains(act.Roles, ws.members[t.Sub])
}

// TicketHeld reports whether the console still holds the ticket: neither
// redeemed, nor dropped, nor past its life.
func (p *Platform) TicketHeld(ticket string) bool {
	parsed, err := contract.ParseTicket(ticket)
	p.mu.Lock()
	defer p.mu.Unlock()
	t := p.tickets.held[parsed.Hash()]
	return err == nil && t != nil && !p.now().After(t.expires)
}

// DropTickets drops every ticket, as a restart of the platform does.
func (p *Platform) DropTickets() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tickets.drop()
}

// EndSession ends the session, at the console or at id., that sub's tickets
// were given under: none of them is good any more, and nothing else of the
// account changes. RevokeSessions and Disable end it too.
func (p *Platform) EndSession(sub string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, t := range p.tickets.held {
		if t.Sub == sub {
			t.ended = true
		}
	}
}

// CorruptStatement spoils the statement of app's next redeem that is
// answered, as how says: the answer itself is signed as ever.
func (p *Platform) CorruptStatement(app string, how StatementFault) error {
	if how < StatementAnotherKey || how > AnswerAnotherTarget {
		return ErrInvalid
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	st := p.apps[app]
	if st == nil {
		return ErrUnknown
	}
	st.statement = how
	return nil
}

// RotateSigningKey makes id. sign with a new key, published beside the ones
// before it.
func (p *Platform) RotateSigningKey() error {
	k, err := jose.GenerateKey()
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tickets.keys = append(p.tickets.keys, k)
	return nil
}

// RetireSigningKeys publishes the key id. signs with, and no other.
func (p *Platform) RetireSigningKeys() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tickets.keys = p.tickets.keys[len(p.tickets.keys)-1:]
}

// KeysDown makes id. stop answering for its key set, each connection ending
// with no answer, or answer again. It still signs.
func (p *Platform) KeysDown(down bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tickets.down = down
}

// KeyCache is id.'s key set as an app keeps it, empty yet: read from Start's
// Platform over HTTP, on the platform's clock.
func (p *Platform) KeyCache() *jose.KeyCache {
	return jose.NewKeyCache(func(ctx context.Context) (*jose.KeySet, error) {
		var hc *http.Client
		if p.server != nil {
			hc = p.server.Client()
		}
		return jose.FetchKeySet(ctx, hc, p.URL()+KeySetPath)
	}, p.now)
}

func (p *Platform) serveKeySet(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	set, down := jose.JWKS{Keys: []jose.JWK{}}, p.tickets.down
	for _, k := range p.tickets.keys {
		set.Keys = append(set.Keys, k.Public().JWK())
	}
	p.mu.Unlock()
	switch {
	case r.Method != http.MethodGet:
		w.WriteHeader(http.StatusMethodNotAllowed)
	case down:
		panic(http.ErrAbortHandler)
	default:
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(marshal(set))
	}
}

// spendRefused spends the ticket of a redeem that Refuse refuses with a
// signed not_found, whose ticket is spent if it existed, or unavailable,
// whose ticket may be: the app may not send either again.
func (p *Platform) spendRefused(app *appState, code string, body []byte) {
	var r contract.TicketRedeem
	if code != contract.CodeNotFound && code != contract.CodeUnavailable || json.Unmarshal(body, &r) != nil {
		return
	}
	parsed, err := contract.ParseTicket(r.Ticket)
	if err != nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if app.corrupt[CallTicketRedeem] != Unsigned {
		delete(p.tickets.held, parsed.Hash())
	}
}

// redeemTicket answers the redeem: the body, then the ticket is spent,
// whatever the answer; one refusal for a ticket that is unknown, late or
// another's, and for a person who may not act now; the person's document
// published, and id.'s statement.
func (p *Platform) redeemTicket(rq *request) answer {
	var r contract.TicketRedeem
	if json.Unmarshal(rq.body, &r) != nil || r.ValidateFor(rq.app.id) != nil {
		return refusal(contract.CodeInvalid, "the redeem is not valid")
	}
	parsed, err := contract.ParseTicket(r.Ticket)
	if err != nil {
		return refusal(contract.CodeInvalid, "the redeem is not valid")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	hash, now := parsed.Hash(), p.now()
	t := p.tickets.held[hash]
	delete(p.tickets.held, hash)
	if t == nil || now.After(t.expires) || t.App != rq.app.id || t.Act != r.Act || t.WorkspaceID != r.WorkspaceID ||
		(t.ItemID == nil) != (r.ItemID == nil) || t.ItemID != nil && *t.ItemID != *r.ItemID || !p.mayActLocked(t) {
		return refusal(contract.CodeNotFound, "not found")
	}
	doc := p.publishLocked(rq.app, t.Sub)
	how := rq.app.statement
	rq.app.statement = 0
	statement, err := p.signStatementLocked(t, hash, now, how)
	if err != nil {
		return refusal(contract.CodeUnavailable, "try again")
	}
	a := contract.TicketAnswer{V: contract.TicketAnswerV, Type: contract.TicketAnswerType, App: t.App, Act: t.Act, WorkspaceID: t.WorkspaceID, ItemID: t.ItemID,
		Sub: t.Sub, Generation: doc.Generation, DocVersion: doc.Version, Statement: statement}
	if how == AnswerAnotherTarget {
		a.WorkspaceID = newUUID()
	}
	return answer{status: http.StatusOK, body: a}
}

func (p *Platform) signStatementLocked(t *heldTicket, hash string, now time.Time, how StatementFault) (string, error) {
	var jti [16]byte
	if _, err := rand.Read(jti[:]); err != nil {
		return "", err
	}
	s := contract.SignInStatement{Iss: Issuer, Aud: Audience(t.App), Sub: t.Sub, AuthTime: t.AuthTime.Unix(), TicketHash: hash,
		Iat: now.Unix(), JTI: base64.RawURLEncoding.EncodeToString(jti[:])}
	const life = int64(contract.SignInStatementLifetime / time.Second)
	key, typ := p.tickets.keys[len(p.tickets.keys)-1], contract.SignInStatementType
	switch how {
	case StatementAnotherKey, StatementForged:
		other, err := jose.GenerateKey()
		if err != nil {
			return "", err
		}
		if how == StatementForged {
			s.Exp = s.Iat + life
			good, err := jose.Sign(key, typ, s)
			if err != nil {
				return "", err
			}
			forged, err := jose.Sign(other, typ, s)
			if err != nil {
				return "", err
			}
			return good[:strings.LastIndexByte(good, '.')] + forged[strings.LastIndexByte(forged, '.'):], nil
		}
		key = other
	case StatementIDToken:
		typ = jose.TypeJWT
	case StatementAnotherIssuer:
		s.Iss += ".example"
	case StatementAnotherAudience:
		s.Aud += "-2"
	case StatementAnotherSub:
		s.Sub = newUUID()
	case StatementAnotherTicket:
		s.TicketHash = contract.TicketHash([32]byte{})
	case StatementOld:
		s.Iat -= life + 1
		s.AuthTime = min(s.AuthTime, s.Iat)
	case StatementAhead:
		s.Iat += life + 1
	case StatementAuthTimeAhead:
		s.AuthTime = s.Iat + 1
	}
	s.Exp = s.Iat + life
	if how == StatementExtraClaim {
		return jose.Sign(key, typ, struct {
			contract.SignInStatement
			Role string `json:"role"`
		}{s, contract.RoleOwner})
	}
	return jose.Sign(key, typ, s)
}
