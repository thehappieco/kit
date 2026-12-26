package contract_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thehappieco/kit/contract"
	"github.com/thehappieco/kit/jose"
)

func TestTheActsAreTheDesignsAndEachCallGivesACopy(t *testing.T) {
	want := []contract.TicketAct{
		{Name: "mailbox.add", Roles: []string{"owner", "admin"}, SignIn: "recent"},
		{Name: "mailbox.password", Item: true, Roles: []string{"owner", "admin", "member"}, SignIn: "recent"},
		{Name: "mailbox.link_start", Roles: []string{"owner", "admin"}, SignIn: "recent"},
		{Name: "mailbox.link_finish", Item: true, Roles: []string{"owner", "admin"}, SignIn: "app"},
		{Name: "mailbox.authorize_start", Item: true, Roles: []string{"owner", "admin", "member"}, SignIn: "any"},
		{Name: "mailbox.authorize_finish", Item: true, Roles: []string{"owner", "admin", "member"}, SignIn: "any"},
	}
	for app, n := range map[string]int{"mailie": 6, contract.ReferenceApp: 6, "wappie": 0, "authie": 0, "": 0} {
		got := contract.TicketActs(app)
		if len(got) != n || n > 0 && !slices.EqualFunc(got, want, func(a, b contract.TicketAct) bool { return fmt.Sprint(a) == fmt.Sprint(b) }) {
			t.Errorf("%s: %+v", app, got)
		}
		for i := range got {
			got[i].Roles[0], got[i].Name = "nobody", "x"
		}
	}
	for _, a := range want {
		got, ok := contract.TicketActOf("mailie", a.Name)
		if !ok || fmt.Sprint(got) != fmt.Sprint(a) {
			t.Errorf("%s: %+v", a.Name, got)
		}
		if _, ok := contract.TicketActOf("wappie", a.Name); ok {
			t.Errorf("wappie has %s", a.Name)
		}
	}
	contract.TicketCodes()[0], contract.TicketStates()[0] = "x", "x"
	if contract.TicketCodes()[0] == "x" || contract.TicketStates()[0] == "x" {
		t.Error("a list is not a copy")
	}
}

func TestTheConstantsAreTheDesigns(t *testing.T) {
	if contract.TicketLifetime != 2*time.Minute || contract.TicketRedeemTimeout != 3*time.Second || contract.TicketRedeemBodyLimit != 4096 ||
		contract.TicketRedeemsPerSecond != 10 || contract.SignInStatementLifetime != time.Minute || contract.MaxSignInStatement != 1024 ||
		contract.TicketCallBodyLimit != 65536 || contract.TicketReadBodyLimit != 4096 || contract.TicketOutcomeLimit != 65536 ||
		contract.TicketOutcomeLifetime != 10*time.Minute || contract.TicketPrefix != "thc_tk_" || contract.TicketLen != 50 ||
		contract.TicketHashLabel != "thehappie-ticket/v1/secret" || contract.SignInStatementType != "thehappie-signin+jwt" {
		t.Error("a constant is not the design's")
	}
	if jose.KeySetMaxAge != time.Hour || jose.KeySetRefetchInterval != 30*time.Second {
		t.Error("the key set's times are not the design's")
	}
}

// Nothing of the ticket, its hash, a statement, a form or a provider's
// address comes out of any verb, of slog's text, or of an error.
func TestNoTypeOfATicketedActPrintsWhatItHolds(t *testing.T) {
	ticket := formatTicket(vecSecret())
	hash := contract.TicketHash(vecSecret())
	const password, statement, url = "hunter2hunter2", "eyJhbGciOi", "https://accounts.google.com/?state=s3cr3t"
	parsed, err := contract.ParseTicket(ticket)
	if err != nil {
		t.Fatal(err)
	}
	call, err := contract.ReadTicketCall("mailbox.password", []byte(`{"ticket":"`+ticket+`","workspace_id":"`+vecTicketTeam+`","item_id":"`+vecMailbox+`","password":"`+password+`"}`))
	if err != nil || call.Ticket() != ticket || string(call.Form()) != `{"password":"`+password+`"}` {
		t.Fatal(err)
	}
	answer := vecTicketAnswer("mailie", contract.TicketMailboxAdd, nil)
	answer.Statement = statement
	values := []any{
		parsed, call, contract.TicketRead{Ticket: ticket}, contract.TicketRedeem{Ticket: ticket, Act: "mailbox.add"}, answer,
		contract.SignInStatement{Aud: vecMailieAud, Sub: vecSub, TicketHash: hash, JTI: vecJTI},
		contract.TicketOutcome{State: "done", Data: mustRaw(contract.TicketStart{URL: url})}, contract.TicketStart{URL: url},
	}
	leaks := []string{ticket, ticket[7:], hash, password, statement, "s3cr3t", vecJTI, "accounts.google", fmt.Sprintf("%x", ticket), "[116 104 99"}
	for _, v := range values {
		var log bytes.Buffer
		slog.New(slog.NewTextHandler(&log, nil)).Info("x", "v", v)
		slog.New(slog.NewJSONHandler(&log, nil)).Info("x", "v", v)
		text := log.String()
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
			text += fmt.Sprintf(verb, v) + "\n" + fmt.Sprintf(verb, []any{v}) + "\n"
		}
		if b, err := json.Marshal(call); err != nil || bytes.Contains(b, []byte(ticket)) || bytes.Contains(b, []byte(password)) {
			t.Errorf("a call's JSON holds %s, %v", b, err)
		}
		for _, leak := range leaks {
			if strings.Contains(text, leak) {
				t.Errorf("%T prints %q:\n%s", v, leak, text)
			}
		}
	}
	// fmt calls no method of what an unexported field holds: these two keep
	// their secrets behind pointers all the same, and of the others an app
	// holds a pointer.
	type held struct {
		call   contract.TicketCall
		parsed contract.ParsedTicket
		calls  []contract.TicketCall
		byKey  map[contract.ParsedTicket]contract.TicketCall
		redeem *contract.TicketRedeem
		answer *contract.TicketAnswer
	}
	redeem := contract.TicketRedeem{Ticket: ticket}
	in := held{call, parsed, []contract.TicketCall{call}, map[contract.ParsedTicket]contract.TicketCall{parsed: call}, &redeem, &answer}
	text := ""
	for _, verb := range []string{"%v", "%+v", "%#v"} {
		text += fmt.Sprintf(verb, in) + fmt.Sprintf(verb, &in) + fmt.Sprintf(verb, []any{in})
	}
	// A verb a pointer does not take prints what it points to, so an app
	// prints such a struct with %v or not at all.
	for _, verb := range []string{"%s", "%q"} {
		if !strings.Contains(fmt.Sprintf(verb, in), ticket) {
			t.Errorf("%s no longer prints what a *TicketRedeem in an unexported field points to: the types' comments, SPEC 11.25 and the changelog can say less", verb)
		}
	}
	in.redeem, in.answer = nil, nil
	for _, verb := range []string{"%s", "%q", "%x", "%X", "%d", "%t"} {
		text += fmt.Sprintf(verb, in) + fmt.Sprintf(verb, &in) + fmt.Sprintf(verb, []any{in})
	}
	for _, leak := range append(leaks, fmt.Sprintf("%x", hash), fmt.Sprintf("%x", password), fmt.Sprintf("%X", ticket)) {
		if strings.Contains(text, leak) {
			t.Errorf("a struct that holds them prints %q:\n%s", leak, text)
		}
	}
	for _, body := range []string{`{"ticket":"` + ticket + `x"}`, `{"ticket":"` + ticket + `","a":1}`, ticket} {
		var r contract.TicketRead
		err := json.Unmarshal([]byte(body), &r)
		if err == nil {
			err = r.Validate()
		}
		if err == nil || strings.Contains(err.Error(), ticket) {
			t.Errorf("%s: %v", body, err)
		}
		if _, err := contract.ReadTicketCall("mailbox.add", []byte(body)); !errors.Is(err, contract.ErrInvalid) || strings.Contains(err.Error(), ticket) {
			t.Errorf("a call: %v", err)
		}
	}
	if _, err := contract.ParseTicket(ticket + "x"); err != contract.ErrTicket { //nolint:errorlint // the one error itself
		t.Errorf("%v", err)
	}
}

func TestATicketIsNoTokenAndATokenNoTicket(t *testing.T) {
	if _, err := contract.ParseToken(formatTicket(vecSecret())); err == nil {
		t.Error("a ticket is read as an API token")
	}
	if contract.TicketHash(vecSecret()) == contract.TokenHash(vecSecret()) {
		t.Error("the same 32 bytes hash alike as a ticket and as a token")
	}
}

func TestACallThatIsNoJSONIsRefused(t *testing.T) {
	good := `{"ticket":"` + formatTicket(vecSecret()) + `","workspace_id":"` + vecTicketTeam + `","item_id":null}`
	if _, err := contract.ReadTicketCall("mailbox.add", []byte(good)); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"empty": "", "cut short": good[:len(good)-1], "two values": good + good, "a text after it": good + "x",
		"not UTF-8":        strings.Replace(good, "{", "{\"n\":\"\xff\",", 1),
		"half a surrogate": strings.Replace(good, "{", `{"n":"\ud800",`, 1),
		"a comma too many": strings.Replace(good, "}", ",}", 1),
	} {
		if c, err := contract.ReadTicketCall("mailbox.add", []byte(body)); !errors.Is(err, contract.ErrInvalid) || c.Ticket() != "" || c.Form() != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// platformOnce answers one redeem as answer says, signed for the request.
func platformOnce(t *testing.T, answer func(w http.ResponseWriter, sign func(body string))) *contract.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer(w, func(body string) {
			contract.SignAnswer(w.Header(), SecretA, "mailie", r.Method, r.RequestURI, r.Header.Get(contract.HeaderNonce), []byte(body), time.Now())
		})
	}))
	t.Cleanup(srv.Close)
	return &contract.Client{App: "mailie", Base: srv.URL, Secret: SecretA, HTTP: srv.Client()}
}

func TestARedeemsAnswerIsTheOneAskedFor(t *testing.T) {
	good := vecTicketAnswer("mailie", contract.TicketMailboxPassword, ptr(vecMailbox))
	redeem := vecRedeem(contract.TicketMailboxPassword, ptr(vecMailbox))
	for name, tc := range map[string]struct {
		mut func(*contract.TicketAnswer)
		ok  bool
	}{
		"the one asked for": {func(*contract.TicketAnswer) {}, true},
		"another app's":     {func(a *contract.TicketAnswer) { a.App = contract.ReferenceApp }, false},
		"another act's":     {func(a *contract.TicketAnswer) { a.Act = contract.TicketMailboxAuthorizeStart }, false},
		"no item's act":     {func(a *contract.TicketAnswer) { a.Act, a.ItemID = contract.TicketMailboxAdd, nil }, false},
		"another item's":    {func(a *contract.TicketAnswer) { a.ItemID = ptr("acc_other") }, false},
		"another workspace": {func(a *contract.TicketAnswer) { a.WorkspaceID = vecOther }, false},
		"of another v":      {func(a *contract.TicketAnswer) { a.V = 2 }, false},
	} {
		t.Run(name, func(t *testing.T) {
			a := good
			tc.mut(&a)
			c := platformOnce(t, func(w http.ResponseWriter, sign func(string)) {
				sign(string(mustRaw(a)))
				_, _ = w.Write(mustRaw(a))
			})
			got, err := c.RedeemTicket(t.Context(), redeem)
			if tc.ok != (err == nil) || !tc.ok && (!errors.Is(err, contract.ErrUnverified) || got != (contract.TicketAnswer{})) {
				t.Fatalf("%+v, %v", got, err)
			}
		})
	}
}

func TestARedeemsRefusalIsReadFromASignedStatusThatIsNot200(t *testing.T) {
	good := string(mustRaw(vecTicketAnswer("mailie", contract.TicketMailboxAdd, nil)))
	redeem := vecRedeem(contract.TicketMailboxAdd, nil)
	for name, tc := range map[string]struct {
		status  int
		body    string
		signed  bool
		refusal string
		ok      bool
	}{
		"a signed not_found":                 {404, `{"code":"not_found","message":"x"}`, true, "not_found", false},
		"an unsigned not_found":              {404, `{"code":"not_found","message":"x"}`, false, "", false},
		"a signed 404 with no code":          {404, `{}`, true, "", false},
		"a code in an answer, ignored":       {200, strings.Replace(good, "{", `{"code":"not_found",`, 1), true, "", true},
		"an answer under a status not 200":   {202, good, true, "", false},
		"a refusal under 200":                {200, `{"code":"not_found","message":"x"}`, true, "", false},
		"an answer that is not signed":       {200, good, false, "", false},
		"an answer with more after its JSON": {200, good + "{}", true, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			c := platformOnce(t, func(w http.ResponseWriter, sign func(string)) {
				if tc.signed {
					sign(tc.body)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			})
			_, err := c.RedeemTicket(t.Context(), redeem)
			var r *contract.Refusal
			switch {
			case tc.ok:
				if err != nil {
					t.Fatal(err)
				}
			case tc.refusal != "":
				if !errors.As(err, &r) || r.Code != tc.refusal {
					t.Fatalf("%v", err)
				}
			case !errors.Is(err, contract.ErrUnverified) || errors.As(err, &r):
				t.Fatalf("%v", err)
			}
		})
	}
}

// A redirect of any kind sends the ticket nowhere, even through a client of
// the app's own that follows them, which RedeemTicket leaves as it was.
func TestARedeemIsSentOnceAndFollowsNoRedirect(t *testing.T) {
	var asked, elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
	t.Cleanup(other.Close)
	c := platformOnce(t, func(w http.ResponseWriter, _ func(string)) {
		asked.Add(1)
		w.Header().Set("Location", other.URL)
		w.WriteHeader(http.StatusTemporaryRedirect)
	})
	if _, err := c.RedeemTicket(t.Context(), vecRedeem(contract.TicketMailboxAdd, nil)); !errors.Is(err, contract.ErrUnverified) {
		t.Fatalf("%v", err)
	}
	if asked.Load() != 1 || elsewhere.Load() != 0 || c.HTTP.CheckRedirect != nil {
		t.Fatalf("%d redeems, %d sent on", asked.Load(), elsewhere.Load())
	}
	c = platformOnce(t, func(http.ResponseWriter, func(string)) {
		asked.Add(1)
		panic(http.ErrAbortHandler)
	})
	_, err := c.RedeemTicket(t.Context(), vecRedeem(contract.TicketMailboxAdd, nil))
	if err == nil || asked.Load() != 2 || strings.Contains(err.Error(), contract.TicketPrefix) || !strings.Contains(err.Error(), "/contract/v1/tickets/redeem") {
		t.Fatalf("%d redeems, %v", asked.Load(), err)
	}
}

func TestARedeemWaitsNoLongerThanItsOwnBound(t *testing.T) {
	restore := contract.ShortenTicketRedeem(30 * time.Millisecond)
	defer restore()
	over := make(chan struct{})
	c := platformOnce(t, func(http.ResponseWriter, func(string)) { <-over })
	defer close(over)
	if _, err := c.RedeemTicket(context.Background(), vecRedeem(contract.TicketMailboxAdd, nil)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("%v", err)
	}
}

func TestARedeemThatCannotHoldIsNotSent(t *testing.T) {
	c := platformOnce(t, func(http.ResponseWriter, func(string)) { t.Error("it was sent") })
	for name, r := range map[string]contract.TicketRedeem{
		"no ticket":         {Act: "mailbox.add", WorkspaceID: vecTicketTeam},
		"no act":            {Ticket: formatTicket(vecSecret()), WorkspaceID: vecTicketTeam},
		"an item too many":  vecRedeem("mailbox.add", ptr(vecMailbox)),
		"an act of nobody":  vecRedeem("number.add", nil),
		"a workspace wrong": {Ticket: formatTicket(vecSecret()), Act: "mailbox.add", WorkspaceID: "team"},
	} {
		if _, err := c.RedeemTicket(t.Context(), r); !errors.Is(err, contract.ErrInvalid) || errors.Is(err, contract.ErrUnverified) {
			t.Errorf("%s: %v", name, err)
		}
	}
	c.App = "wappie"
	if _, err := c.RedeemTicket(t.Context(), vecRedeem("mailbox.add", nil)); !errors.Is(err, contract.ErrInvalid) {
		t.Errorf("wappie: %v", err)
	}
}

// Seconds are whole and the app's clock is not: the edges, to the
// nanosecond.
func TestAStatementsLifeEndsAtItsEdges(t *testing.T) {
	key := vecSigningKey(1)
	raw, err := json.Marshal(jose.JWKS{Keys: []jose.JWK{key.Public().JWK()}})
	if err != nil {
		t.Fatal(err)
	}
	keys := jose.NewKeyCache(func(context.Context) (*jose.KeySet, error) { return jose.ParseKeySet(raw) }, nil)
	hash := contract.TicketHash(vecSecret())
	s := contract.SignInStatement{Iss: vecIssuer, Aud: vecMailieAud, Sub: vecSub, AuthTime: Now.Unix(), TicketHash: hash, Iat: Now.Unix(), Exp: Now.Unix() + 60, JTI: vecJTI}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	text, err := jose.Sign(key, contract.SignInStatementType, s)
	if err != nil {
		t.Fatal(err)
	}
	want := contract.SignInCheck{Issuer: vecIssuer, Audience: vecMailieAud, Sub: vecSub, TicketHash: hash}
	for off, ok := range map[time.Duration]bool{
		0: true, time.Minute: true, time.Minute + 1: false, -time.Minute: true, -time.Minute - 1: false,
	} {
		got, err := contract.ReadSignInStatement(t.Context(), keys, text, want, Now.Add(off))
		if ok && (err != nil || got != s) || !ok && !errors.Is(err, contract.ErrSignInStatement) {
			t.Errorf("at %v: %v", off, err)
		}
	}
	// An app that configured nothing takes nothing.
	for name, w := range map[string]contract.SignInCheck{
		"nothing": {}, "no issuer": {Audience: want.Audience, Sub: want.Sub, TicketHash: want.TicketHash},
		"no audience": {Issuer: want.Issuer, Sub: want.Sub, TicketHash: want.TicketHash},
		"no person":   {Issuer: want.Issuer, Audience: want.Audience, TicketHash: want.TicketHash},
		"no ticket":   {Issuer: want.Issuer, Audience: want.Audience, Sub: want.Sub},
	} {
		if _, err := contract.ReadSignInStatement(t.Context(), keys, text, w, Now); !errors.Is(err, contract.ErrSignInStatement) {
			t.Errorf("%s: %v", name, err)
		}
	}
	down := jose.NewKeyCache(func(context.Context) (*jose.KeySet, error) { return nil, errors.New("down") }, nil)
	if _, err := contract.ReadSignInStatement(t.Context(), down, text, want, Now); !errors.Is(err, jose.ErrKeySetUnread) || errors.Is(err, contract.ErrSignInStatement) {
		t.Errorf("with no key set: %v", err)
	}
	// The longest statement an issuer of ours can make fits.
	if len(text) > contract.MaxSignInStatement/2+200 {
		t.Errorf("a statement of %d characters", len(text))
	}
}

// An answer in general may carry an object beside a refusal, for an act that
// has one; none of this release's has, in any state but a start's done.
func TestARefusalOfTheseActsCarriesNoData(t *testing.T) {
	code := contract.CodeStopped
	o := contract.TicketOutcome{State: contract.TicketRefused, Code: &code, Data: json.RawMessage(`{"a":1}`)}
	if err := o.Validate(); err != nil {
		t.Errorf("in general: %v", err)
	}
	for _, act := range contract.TicketActs("mailie") {
		if o.ValidateFor(act.Name) == nil || o.ValidateRead(act.Name) == nil {
			t.Errorf("%s: taken", act.Name)
		}
	}
}
