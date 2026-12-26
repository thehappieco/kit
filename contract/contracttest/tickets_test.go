package contracttest_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thehappieco/kit/contract"
	"github.com/thehappieco/kit/contract/contracttest"
	"github.com/thehappieco/kit/jose"
)

// ticketSetup is Ana, owner of a team both apps know, and what Mailie holds
// to check a statement with.
type ticketSetup struct {
	*harness
	mailie *contract.Client
	team   string
	keys   *jose.KeyCache
}

func newTickets(t *testing.T) *ticketSetup {
	t.Helper()
	h := newHarness(t, contracttest.Options{Apps: []contracttest.App{wappie(), {ID: "mailie", Current: secretB}, {ID: contract.ReferenceApp, Current: secretC}}})
	s := &ticketSetup{harness: h, mailie: h.p.Client("mailie"), keys: h.p.KeyCache()}
	for _, sub := range []string{anaSub, bobSub} {
		if _, err := h.p.AddAccount(sub); err != nil {
			t.Fatal(err)
		}
		for _, app := range []string{"mailie", "wappie", contract.ReferenceApp} {
			if _, err := h.p.Client(app).Subscribe(t.Context(), sub); err != nil {
				t.Fatal(err)
			}
		}
	}
	var err error
	if s.team, err = h.p.AddTeam("Loja", anaSub); err != nil {
		t.Fatal(err)
	}
	return s
}

// give gives Ana a ticket for Mailie's act on item, nil for none.
func (s *ticketSetup) give(t *testing.T, act string, item *string) (string, contract.TicketRedeem) {
	t.Helper()
	ticket, err := s.p.GiveTicket(contracttest.Ticket{App: "mailie", Act: act, WorkspaceID: s.team, ItemID: item, Sub: anaSub, AuthTime: s.clock.Now().Add(-time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	return ticket, contract.TicketRedeem{Ticket: ticket, Act: act, WorkspaceID: s.team, ItemID: item}
}

// check is the statement's reading, as Mailie does it.
func (s *ticketSetup) check(t *testing.T, r contract.TicketRedeem, a contract.TicketAnswer) (contract.SignInStatement, error) {
	t.Helper()
	parsed, err := contract.ParseTicket(r.Ticket)
	if err != nil {
		t.Fatal(err)
	}
	return contract.ReadSignInStatement(t.Context(), s.keys, a.Statement,
		contract.SignInCheck{Issuer: contracttest.Issuer, Audience: contracttest.Audience("mailie"), Sub: a.Sub, TicketHash: parsed.Hash()}, s.clock.Now())
}

func TestATicketTellsTheAppWhoThePersonIsOnce(t *testing.T) {
	s := newTickets(t)
	for _, act := range contract.TicketActs("mailie") {
		var item *string
		if act.Item {
			item = ptr("acc_1")
		}
		ticket, redeem := s.give(t, act.Name, item)
		if !s.p.TicketHeld(ticket) {
			t.Fatal("the ticket is not held")
		}
		a, err := s.mailie.RedeemTicket(t.Context(), redeem)
		if err != nil {
			t.Fatalf("%s: %v", act.Name, err)
		}
		doc, err := s.mailie.Account(t.Context(), anaSub)
		if err != nil || a.Sub != anaSub || a.DocVersion != doc.Version || a.Generation != doc.Generation {
			t.Fatalf("%s: %+v, %v", act.Name, a, err)
		}
		st, err := s.check(t, redeem, a)
		if err != nil || st.AuthTime != s.clock.Now().Add(-time.Minute).Unix() {
			t.Fatalf("%s: %v, %v", act.Name, st, err)
		}
		// Spent: a second redeem of it is refused, and the statement opens
		// nothing for another ticket.
		if s.p.TicketHeld(ticket) {
			t.Fatal("a ticket spent is still held")
		}
		_, err = s.mailie.RedeemTicket(t.Context(), redeem)
		refusedWith(t, "the ticket again", err, contract.CodeNotFound)
		_, next := s.give(t, act.Name, item)
		if _, err := s.check(t, next, a); !errors.Is(err, contract.ErrSignInStatement) {
			t.Fatalf("a statement for another ticket: %v", err)
		}
		s.clock.Add(time.Second) // the redeems' rate
	}
}

// The document the answer names is published by the redeem: a role changed
// just before it is in it.
func TestARedeemPublishesThePersonsDocument(t *testing.T) {
	s := newTickets(t)
	if err := s.p.HoldPublishing("mailie"); err != nil {
		t.Fatal(err)
	}
	if err := s.p.RenameTeam(s.team, "Filial"); err != nil {
		t.Fatal(err)
	}
	before, err := s.mailie.Feed(t.Context(), 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, redeem := s.give(t, contract.TicketMailboxAdd, nil)
	a, err := s.mailie.RedeemTicket(t.Context(), redeem)
	if err != nil || a.DocVersion <= before.Head {
		t.Fatalf("%+v after %d, %v", a, before.Head, err)
	}
}

// One signed not_found for every reason a ticket is not good, and whatever
// was asked of it, it is spent.
func TestATicketIsRefusedAlikeWhateverIsWrongWithIt(t *testing.T) {
	revoke := func(s *ticketSetup, at time.Duration) error {
		return s.p.RevokeSessions(anaSub, s.clock.Now().Add(at), false)
	}
	for name, tc := range map[string]struct {
		mut  func(*contract.TicketRedeem)
		then func(s *ticketSetup) error
		app  string
	}{
		"for another act":        {mut: func(r *contract.TicketRedeem) { r.Act = contract.TicketMailboxAuthorizeStart }},
		"for an act on no item":  {mut: func(r *contract.TicketRedeem) { r.Act, r.ItemID = contract.TicketMailboxAdd, nil }},
		"for another item":       {mut: func(r *contract.TicketRedeem) { r.ItemID = ptr("acc_2") }},
		"for another workspace":  {mut: func(r *contract.TicketRedeem) { r.WorkspaceID = teamID }},
		"from another app":       {app: contract.ReferenceApp},
		"never given":            {mut: func(r *contract.TicketRedeem) { r.Ticket = contract.TicketPrefix + strings.Repeat("A", 43) }},
		"late":                   {then: func(s *ticketSetup) error { s.clock.Add(contract.TicketLifetime + time.Nanosecond); return nil }},
		"after a restart":        {then: func(s *ticketSetup) error { s.p.DropTickets(); return nil }},
		"after a new generation": {then: func(s *ticketSetup) error { s.p.NewGeneration(); return nil }},
		"session ended":          {then: func(s *ticketSetup) error { s.p.EndSession(anaSub); return nil }},
		"sessions revoked":       {then: func(s *ticketSetup) error { return revoke(s, 0) }},
		"account disabled":       {then: func(s *ticketSetup) error { return s.p.Disable(anaSub, s.clock.Now()) }},
		"team closed":            {then: func(s *ticketSetup) error { return s.p.CloseTeam(s.team) }},
		"no longer a member": {then: func(s *ticketSetup) error {
			return errors.Join(s.p.SetRole(s.team, bobSub, contract.RoleOwner), s.p.RemoveMember(s.team, anaSub))
		}},
		"no longer followed": {then: func(s *ticketSetup) error { return s.mailie.Unsubscribe(context.Background(), anaSub) }},
	} {
		t.Run(name, func(t *testing.T) {
			s := newTickets(t)
			ticket, redeem := s.give(t, contract.TicketMailboxPassword, ptr("acc_1"))
			if tc.then != nil {
				if err := tc.then(s); err != nil {
					t.Fatal(err)
				}
			}
			asked, c := redeem, s.mailie
			if tc.mut != nil {
				tc.mut(&asked)
			}
			if tc.app != "" {
				c = s.p.Client(tc.app)
			}
			a, err := c.RedeemTicket(t.Context(), asked)
			refusedWith(t, "the redeem", err, contract.CodeNotFound)
			if a != (contract.TicketAnswer{}) {
				t.Fatalf("%+v", a)
			}
			if asked.Ticket == ticket {
				if s.p.TicketHeld(ticket) {
					t.Fatal("the ticket is not spent")
				}
				_, err = s.mailie.RedeemTicket(t.Context(), redeem)
				refusedWith(t, "the same ticket, as it was given", err, contract.CodeNotFound)
			}
		})
	}
}

func TestATicketStillGood(t *testing.T) {
	s := newTickets(t)
	if err := s.p.SetRole(s.team, bobSub, contract.RoleMember); err != nil {
		t.Fatal(err)
	}
	// At the last moment of its life, for a member, after a sign-out before
	// the sign-in.
	signedIn := s.clock.Now()
	if err := s.p.RevokeSessions(bobSub, signedIn.Add(-time.Second), false); err != nil {
		t.Fatal(err)
	}
	ticket, err := s.p.GiveTicket(contracttest.Ticket{App: "mailie", Act: contract.TicketMailboxPassword, WorkspaceID: s.team, ItemID: ptr("acc_1"), Sub: bobSub})
	if err != nil {
		t.Fatal(err)
	}
	s.clock.Add(contract.TicketLifetime)
	a, err := s.mailie.RedeemTicket(t.Context(), contract.TicketRedeem{Ticket: ticket, Act: contract.TicketMailboxPassword, WorkspaceID: s.team, ItemID: ptr("acc_1")})
	if err != nil || a.Sub != bobSub {
		t.Fatalf("%+v, %v", a, err)
	}
}

func TestTheConsoleGivesNoTicketForAnActThatCannotBe(t *testing.T) {
	s := newTickets(t)
	if err := s.p.SetRole(s.team, bobSub, contract.RoleMember); err != nil {
		t.Fatal(err)
	}
	good := contracttest.Ticket{App: "mailie", Act: contract.TicketMailboxAdd, WorkspaceID: s.team, Sub: anaSub}
	for name, tc := range map[string]struct {
		mut  func(*contracttest.Ticket)
		want error
	}{
		"as it is":               {func(*contracttest.Ticket) {}, nil},
		"wappie, with no act":    {func(k *contracttest.Ticket) { k.App = "wappie" }, contracttest.ErrInvalid},
		"an app not served":      {func(k *contracttest.Ticket) { k.App = "other" }, contracttest.ErrInvalid},
		"an item too many":       {func(k *contracttest.Ticket) { k.ItemID = ptr("acc_1") }, contracttest.ErrInvalid},
		"an item too few":        {func(k *contracttest.Ticket) { k.Act = contract.TicketMailboxPassword }, contracttest.ErrInvalid},
		"a member, to add":       {func(k *contracttest.Ticket) { k.Sub = bobSub }, contracttest.ErrUnknown},
		"nobody":                 {func(k *contracttest.Ticket) { k.Sub = eventA }, contracttest.ErrUnknown},
		"another workspace":      {func(k *contracttest.Ticket) { k.WorkspaceID = "0199c0de-0000-7000-8000-00000000000a" }, contracttest.ErrUnknown},
		"no workspace":           {func(k *contracttest.Ticket) { k.WorkspaceID = "" }, contracttest.ErrInvalid},
		"a personal one's owner": {func(k *contracttest.Ticket) { k.WorkspaceID = personalOf(t, s, anaSub) }, nil},
	} {
		k := good
		tc.mut(&k)
		if ticket, err := s.p.GiveTicket(k); !errors.Is(err, tc.want) || (err == nil) != (len(ticket) == contract.TicketLen) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func personalOf(t *testing.T, s *ticketSetup, sub string) string {
	t.Helper()
	d, err := s.mailie.Account(t.Context(), sub)
	if err != nil {
		t.Fatal(err)
	}
	return d.Workspaces[0].ID
}

func TestAStatementSpoiltIsRefusedForWhatItIs(t *testing.T) {
	for name, tc := range map[string]struct {
		how  contracttest.StatementFault
		want error
	}{
		"another key":      {contracttest.StatementAnotherKey, jose.ErrUnknownKey},
		"forged":           {contracttest.StatementForged, jose.ErrSignature},
		"an ID token":      {contracttest.StatementIDToken, jose.ErrHeader},
		"a claim more":     {contracttest.StatementExtraClaim, contract.ErrSignInStatement},
		"another issuer":   {contracttest.StatementAnotherIssuer, contract.ErrSignInStatement},
		"another audience": {contracttest.StatementAnotherAudience, contract.ErrSignInStatement},
		"another sub":      {contracttest.StatementAnotherSub, contract.ErrSignInStatement},
		"another ticket":   {contracttest.StatementAnotherTicket, contract.ErrSignInStatement},
		"old":              {contracttest.StatementOld, contract.ErrSignInStatement},
		"ahead":            {contracttest.StatementAhead, contract.ErrSignInStatement},
		"auth_time ahead":  {contracttest.StatementAuthTimeAhead, contract.ErrSignInStatement},
	} {
		t.Run(name, func(t *testing.T) {
			s := newTickets(t)
			if err := s.p.CorruptStatement("mailie", tc.how); err != nil {
				t.Fatal(err)
			}
			_, redeem := s.give(t, contract.TicketMailboxAdd, nil)
			a, err := s.mailie.RedeemTicket(t.Context(), redeem)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.check(t, redeem, a); !errors.Is(err, tc.want) {
				t.Fatalf("%v, want %v", err, tc.want)
			}
			// The next is good again.
			_, redeem = s.give(t, contract.TicketMailboxAdd, nil)
			if a, err = s.mailie.RedeemTicket(t.Context(), redeem); err != nil {
				t.Fatal(err)
			}
			if _, err := s.check(t, redeem, a); err != nil {
				t.Fatal(err)
			}
		})
	}
	s := newTickets(t)
	if err := s.p.CorruptStatement("mailie", contracttest.AnswerAnotherTarget); err != nil {
		t.Fatal(err)
	}
	ticket, redeem := s.give(t, contract.TicketMailboxAdd, nil)
	if _, err := s.mailie.RedeemTicket(t.Context(), redeem); !errors.Is(err, contract.ErrUnverified) || s.p.TicketHeld(ticket) {
		t.Fatalf("another redeem's answer: %v", err)
	}
	for _, err := range []error{s.p.CorruptStatement("mailie", 0), s.p.CorruptStatement("mailie", contracttest.AnswerAnotherTarget+1)} {
		if !errors.Is(err, contracttest.ErrInvalid) {
			t.Errorf("a fault nobody named: %v", err)
		}
	}
	if err := s.p.CorruptStatement("other", contracttest.StatementOld); !errors.Is(err, contracttest.ErrUnknown) {
		t.Errorf("%v", err)
	}
}

// id. rotates its key: the app reads the set again for the new one, and
// refuses the old one once retired and read.
func TestAnAppFollowsIdsRotation(t *testing.T) {
	s := newTickets(t)
	redeem := func() (contract.TicketRedeem, contract.TicketAnswer) {
		t.Helper()
		_, r := s.give(t, contract.TicketMailboxAdd, nil)
		a, err := s.mailie.RedeemTicket(t.Context(), r)
		if err != nil {
			t.Fatal(err)
		}
		return r, a
	}
	r1, a1 := redeem()
	if _, err := s.check(t, r1, a1); err != nil {
		t.Fatal(err)
	}
	if err := s.p.RotateSigningKey(); err != nil {
		t.Fatal(err)
	}
	r2, a2 := redeem()
	if _, err := s.check(t, r2, a2); !errors.Is(err, jose.ErrUnknownKey) {
		t.Fatalf("the set was read twice within 30 s: %v", err)
	}
	s.clock.Add(jose.KeySetRefetchInterval)
	for _, x := range []struct {
		r contract.TicketRedeem
		a contract.TicketAnswer
	}{{r2, a2}, {r1, a1}} {
		if _, err := s.check(t, x.r, x.a); err != nil {
			t.Fatal(err)
		}
	}
	// Down, the set kept goes on; retired and read again, the old key is
	// nobody's.
	s.p.KeysDown(true)
	s.p.RetireSigningKeys()
	s.clock.Add(29 * time.Second)
	if _, err := s.check(t, r2, a2); err != nil {
		t.Fatalf("with id.'s keys unread: %v", err)
	}
	fresh := s.p.KeyCache()
	if _, err := fresh.Payload(t.Context(), a2.Statement, contract.SignInStatementType); !errors.Is(err, jose.ErrKeySetUnread) {
		t.Fatalf("an app that never read the set: %v", err)
	}
	s.p.KeysDown(false)
	s.clock.Add(jose.KeySetRefetchInterval)
	if _, err := fresh.Payload(t.Context(), a1.Statement, contract.SignInStatementType); !errors.Is(err, jose.ErrUnknownKey) {
		t.Fatalf("the retired key: %v", err)
	}
	if _, err := fresh.Payload(t.Context(), a2.Statement, contract.SignInStatementType); err != nil {
		t.Fatal(err)
	}
}

// With no key set at all an app asks for one first, and spends no ticket it
// could not check the statement of.
func TestAnAppWithNoKeySetSpendsNoTicket(t *testing.T) {
	s := newTickets(t)
	s.p.KeysDown(true)
	ticket, redeem := s.give(t, contract.TicketMailboxAdd, nil)
	if err := s.keys.Ready(t.Context()); !errors.Is(err, jose.ErrKeySetUnread) || !s.p.TicketHeld(ticket) {
		t.Fatalf("%v", err)
	}
	s.p.KeysDown(false)
	s.clock.Add(jose.KeySetRefetchInterval)
	if err := s.keys.Ready(t.Context()); err != nil {
		t.Fatal(err)
	}
	s.p.KeysDown(true)
	a, err := s.mailie.RedeemTicket(t.Context(), redeem)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.check(t, redeem, a); err != nil {
		t.Fatal(err)
	}
}

func TestEveryRefusalOfARedeemReachesTheAppAsWhatItIs(t *testing.T) {
	s := newTickets(t)
	for _, code := range []string{contract.CodeRateLimited, contract.CodeUnavailable, contract.CodeInvalid, contract.CodeReplay, contract.CodeNotFound} {
		if err := s.p.Refuse("mailie", contracttest.CallTicketRedeem, code); err != nil {
			t.Fatal(err)
		}
		ticket, redeem := s.give(t, contract.TicketMailboxAdd, nil)
		_, err := s.mailie.RedeemTicket(t.Context(), redeem)
		refusedWith(t, code, err, code)
		spent := code == contract.CodeNotFound || code == contract.CodeUnavailable
		if s.p.TicketHeld(ticket) == spent {
			t.Errorf("%s: spent %v, want %v", code, !spent, spent)
		}
		if _, err := s.mailie.RedeemTicket(t.Context(), redeem); spent {
			refusedWith(t, code+", sent again", err, contract.CodeNotFound)
		} else if err != nil {
			t.Errorf("%s, sent again: %v", code, err)
		}
	}
	// Unsigned, a not_found says nothing of the ticket.
	unsigned := func(code string) {
		t.Helper()
		s.clock.Add(time.Second)
		if err := s.p.Refuse("mailie", contracttest.CallTicketRedeem, code); err != nil {
			t.Fatal(err)
		}
		ticket, redeem := s.give(t, contract.TicketMailboxAdd, nil)
		_, err := s.mailie.RedeemTicket(t.Context(), redeem)
		if !s.p.TicketHeld(ticket) {
			t.Errorf("an unsigned %s spent the ticket", code)
		}
		var r *contract.Refusal
		if !errors.Is(err, contract.ErrUnverified) || errors.As(err, &r) {
			t.Errorf("an unsigned %s: %v", code, err)
		}
	}
	for _, code := range []string{contract.CodeNotFound, contract.CodeRateLimited} {
		if err := s.p.Corrupt("mailie", contracttest.CallTicketRedeem, contracttest.Unsigned); err != nil {
			t.Fatal(err)
		}
		unsigned(code)
	}
	for _, code := range []string{contract.CodeUnauthenticated, contract.CodeStale, contract.CodeTooLarge} {
		unsigned(code)
	}
}

func TestASessionThatEndsWhenThePersonSignedInHasEnded(t *testing.T) {
	s := newTickets(t)
	s.clock.Add(123456789 * time.Nanosecond)
	for name, end := range map[string]func(at time.Time) error{
		"every session revoked": func(at time.Time) error { return s.p.RevokeSessions(anaSub, at, false) },
		"disabled and enabled":  func(at time.Time) error { return errors.Join(s.p.Disable(anaSub, at), s.p.Enable(anaSub)) },
	} {
		s.clock.Add(time.Second)
		now := s.clock.Now()
		r := contract.TicketRedeem{Act: contract.TicketMailboxAdd, WorkspaceID: s.team}
		var err error
		if r.Ticket, err = s.p.GiveTicket(contracttest.Ticket{App: "mailie", Act: r.Act, WorkspaceID: r.WorkspaceID, Sub: anaSub}); err != nil {
			t.Fatal(err)
		}
		if err := end(now); err != nil {
			t.Fatal(err)
		}
		_, err = s.mailie.RedeemTicket(t.Context(), r)
		refusedWith(t, name, err, contract.CodeNotFound)
	}
}

func TestTheAudienceIsTheAppsClientAtID(t *testing.T) {
	for app, want := range map[string]string{"mailie": "mailie-app", "wappie": "wappie-app", contract.ReferenceApp: "fakeproduct"} {
		if got := contracttest.Audience(app); got != want {
			t.Errorf("%s: %s", app, got)
		}
	}
}

func TestAnAnswerLostOrLateHasSpentItsTicket(t *testing.T) {
	s := newTickets(t)
	ticket, redeem := s.give(t, contract.TicketMailboxAdd, nil)
	if err := s.p.Lose("mailie", contracttest.CallTicketRedeem); err != nil {
		t.Fatal(err)
	}
	if _, err := s.mailie.RedeemTicket(t.Context(), redeem); err == nil || errors.Is(err, contract.ErrUnverified) || s.p.TicketHeld(ticket) {
		t.Fatalf("a lost answer: %v", err)
	}
	ticket, redeem = s.give(t, contract.TicketMailboxAdd, nil)
	until := make(chan struct{})
	if err := s.p.Hold("mailie", contracttest.CallTicketRedeem, until); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { _, err := s.mailie.RedeemTicket(ctx, redeem); done <- err }()
	for s.p.TicketHeld(ticket) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("a late answer: %v", err)
	}
	// Held until its time, an answer is as good as any.
	_, redeem = s.give(t, contract.TicketMailboxAdd, nil)
	if err := s.p.Hold("mailie", contracttest.CallTicketRedeem, until); err != nil {
		t.Fatal(err)
	}
	close(until)
	if _, err := s.mailie.RedeemTicket(t.Context(), redeem); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(s.p.Hold("mailie", "x", nil), s.p.Lose("mailie", "x")); !errors.Is(err, contracttest.ErrInvalid) {
		t.Errorf("a call nobody has: %v", err)
	}
	if err := s.p.Lose("other", contracttest.CallFeed); !errors.Is(err, contracttest.ErrUnknown) {
		t.Errorf("%v", err)
	}
}

// Ten redeems a second, apart from the app's 50 requests: the eleventh is a
// signed refusal that spends neither its ticket nor its nonce, and the rest
// of the contract goes on. Past twenty that were never signed, the refusal
// comes before the signature.
func TestAFloodOfRedeemsLeavesTheContractAlone(t *testing.T) {
	s := newTickets(t)
	s.clock.Add(time.Second)
	for range contract.TicketRedeemsPerSecond {
		_, redeem := s.give(t, contract.TicketMailboxAdd, nil)
		if _, err := s.mailie.RedeemTicket(t.Context(), redeem); err != nil {
			t.Fatal(err)
		}
	}
	ticket, redeem := s.give(t, contract.TicketMailboxAdd, nil)
	_, err := s.mailie.RedeemTicket(t.Context(), redeem)
	refusedWith(t, "the eleventh", err, contract.CodeRateLimited)
	if !s.p.TicketHeld(ticket) {
		t.Fatal("it spent its ticket")
	}
	body := string(mustJSON(t, redeem))
	for range 2*contract.TicketRedeemsPerSecond + 5 {
		s.send(t, call{method: "POST", target: "/contract/v1/tickets/redeem", body: body, app: "mailie", secret: secretC})
	}
	last := s.send(t, call{method: "POST", target: "/contract/v1/tickets/redeem", body: body, app: "mailie", secret: secretB})
	if last.status != http.StatusTooManyRequests || last.header.Get(contract.HeaderSignature) != "" {
		t.Fatalf("%d, signed %q", last.status, last.header.Get(contract.HeaderSignature))
	}
	for range contracttest.DefaultPerSecond - 1 {
		if _, err := s.mailie.Account(t.Context(), anaSub); err != nil {
			t.Fatalf("the contract's other calls: %v", err)
		}
	}
	s.clock.Add(100 * time.Millisecond)
	if _, err := s.mailie.RedeemTicket(t.Context(), redeem); err != nil {
		t.Fatalf("a tenth of a second later: %v", err)
	}
}

func TestARedeemsBodyIsReadStrictly(t *testing.T) {
	s := newTickets(t)
	ticket, redeem := s.give(t, contract.TicketMailboxAdd, nil)
	good := string(mustJSON(t, redeem))
	for name, tc := range map[string]struct {
		target, body, code string
		signed             bool
	}{
		"a member more":  {"", strings.Replace(good, "{", `{"a":1,`, 1), contract.CodeInvalid, true},
		"two values":     {"", good + good, contract.CodeInvalid, true},
		"nothing":        {"", "", contract.CodeInvalid, true},
		"wappie's act":   {"", strings.Replace(good, "mailbox.add", "number.add", 1), contract.CodeInvalid, true},
		"a query":        {"?a=1", good, contract.CodeInvalid, true},
		"over 4 KiB":     {"", good + strings.Repeat(" ", contract.TicketRedeemBodyLimit), contract.CodeTooLarge, false},
		"another method": {"/", good, contract.CodeNotFound, false},
	} {
		a := s.send(t, call{method: "POST", target: "/contract/v1/tickets/redeem" + tc.target, body: tc.body, app: "mailie", secret: secretB})
		var e contract.Error
		if json.Unmarshal(a.body, &e) != nil || e.Code != tc.code || (a.header.Get(contract.HeaderSignature) != "") != tc.signed {
			t.Errorf("%s: %d %s", name, a.status, a.body)
		}
	}
	if !s.p.TicketHeld(ticket) {
		t.Error("a body refused spent the ticket")
	}
}

// page is an app's side of one act, written from the contract's types, and
// the page's: the same ticket twice at once is one redeem and one run, and a
// read finds what became of an answer that was lost.
func TestAnAppRunsAnActOnceForItsTicket(t *testing.T) {
	s := newTickets(t)
	type note struct {
		target contract.TicketRedeem
		out    contract.TicketOutcome
	}
	var (
		mu    sync.Mutex
		notes = map[contract.ParsedTicket]*note{}
		runs  int
	)
	word := func(code string) contract.TicketOutcome {
		return contract.TicketOutcome{State: contract.TicketRefused, Code: &code}
	}
	answer := func(w http.ResponseWriter, o contract.TicketOutcome) {
		code := ""
		if o.Code != nil {
			code = *o.Code
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(contract.TicketCodeStatus(code))
		_ = json.NewEncoder(w).Encode(o)
	}
	app := http.NewServeMux()
	app.HandleFunc("POST /v1/console/mailbox.password", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, contract.TicketCallBodyLimit+1))
		call, err := contract.ReadTicketCall(contract.TicketMailboxPassword, body)
		if err != nil {
			answer(w, word(contract.CodeInvalid))
			return
		}
		parsed, _ := contract.ParseTicket(call.Ticket())
		redeem := contract.TicketRedeem{Ticket: call.Ticket(), Act: contract.TicketMailboxPassword, WorkspaceID: call.WorkspaceID, ItemID: call.ItemID}
		mu.Lock()
		if n := notes[parsed]; n != nil {
			out := n.out
			if n.target.WorkspaceID != redeem.WorkspaceID || *n.target.ItemID != *redeem.ItemID {
				out = word(contract.CodeTicketRefused)
			}
			mu.Unlock()
			answer(w, out)
			return
		}
		n := &note{target: redeem, out: contract.TicketOutcome{State: contract.TicketRunning}}
		notes[parsed] = n
		mu.Unlock()
		out := func() contract.TicketOutcome {
			a, err := s.mailie.RedeemTicket(r.Context(), redeem)
			if err != nil {
				mu.Lock()
				delete(notes, parsed)
				mu.Unlock()
				var refusal *contract.Refusal
				if errors.As(err, &refusal) && refusal.Code == contract.CodeNotFound {
					return word(contract.CodeTicketRefused)
				}
				return word(contract.CodeTryAgain)
			}
			if _, err := s.check(t, redeem, a); err != nil {
				return word(contract.CodeTryAgain)
			}
			mu.Lock()
			defer mu.Unlock()
			runs++
			seq := int64(runs)
			return contract.TicketOutcome{State: contract.TicketDone, ItemID: call.ItemID, StateSeq: &seq}
		}()
		mu.Lock()
		n.out = out
		mu.Unlock()
		answer(w, out)
	})
	app.HandleFunc("POST /v1/console/status", func(w http.ResponseWriter, r *http.Request) {
		var read contract.TicketRead
		if json.NewDecoder(r.Body).Decode(&read) != nil || read.Validate() != nil {
			code := contract.CodeInvalid
			answer(w, contract.TicketOutcome{State: contract.TicketUnknown, Code: &code})
			return
		}
		parsed, _ := contract.ParseTicket(read.Ticket)
		mu.Lock()
		defer mu.Unlock()
		if n := notes[parsed]; n != nil {
			answer(w, n.out)
			return
		}
		answer(w, contract.TicketOutcome{State: contract.TicketUnknown})
	})
	srv := httptest.NewServer(app)
	t.Cleanup(srv.Close)
	send := func(path, body string) contract.TicketOutcome {
		t.Helper()
		res, err := srv.Client().Post(srv.URL+"/v1/console/"+path, "application/json", strings.NewReader(body)) //nolint:noctx // a test's own server
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		var o contract.TicketOutcome
		if err := json.NewDecoder(res.Body).Decode(&o); err != nil {
			t.Fatal(err)
		}
		err = o.ValidateFor(contract.TicketMailboxPassword)
		if path == "status" {
			err = o.ValidateRead(contract.TicketMailboxPassword)
		}
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	ticket, _ := s.give(t, contract.TicketMailboxPassword, ptr("acc_1"))
	act := func(ticket, item string) string {
		return `{"ticket":"` + ticket + `","workspace_id":"` + s.team + `","item_id":"` + item + `","password":"x"}`
	}
	if o := send("status", `{"ticket":"`+ticket+`"}`); o.State != contract.TicketUnknown {
		t.Fatalf("a ticket not sent yet: %v", o)
	}
	until := make(chan struct{})
	if err := s.p.Hold("mailie", contracttest.CallTicketRedeem, until); err != nil {
		t.Fatal(err)
	}
	first := make(chan contract.TicketOutcome, 1)
	go func() { first <- send("mailbox.password", act(ticket, "acc_1")) }()
	for s.p.TicketHeld(ticket) {
		time.Sleep(time.Millisecond)
	}
	if o := send("mailbox.password", act(ticket, "acc_1")); o.State != contract.TicketRunning {
		t.Fatalf("a copy meanwhile: %v", o)
	}
	if o := send("mailbox.password", act(ticket, "acc_2")); o.State != contract.TicketRefused || *o.Code != contract.CodeTicketRefused {
		t.Fatalf("the ticket for another item: %v", o)
	}
	close(until)
	if o := <-first; o.State != contract.TicketDone || *o.ItemID != "acc_1" {
		t.Fatalf("%v", o)
	}
	if o := send("status", `{"ticket":"`+ticket+`"}`); o.State != contract.TicketDone || runs != 1 {
		t.Fatalf("%v, %d runs", o, runs)
	}
	if o := send("mailbox.password", act(contract.TicketPrefix+strings.Repeat("A", 43), "acc_1")); *o.Code != contract.CodeTicketRefused {
		t.Fatalf("a made-up ticket: %v", o)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
