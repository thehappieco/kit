package contract_test

// The kit's generator of wire-v013.json (kit v0.13.0, SPEC section 11.19):
// what rides the address book's release but is not the address book, Wappie's
// notice credentials_revoked. Every case states the outcome the spec asks of
// it, and the generator fails rather than write a case whose outcome the code
// does not give.

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/thehappieco/kit/contract"
)

// v013Team is the made-up team of this file.
const v013Team = "0199c000-0000-7000-8000-00000000beef"

// WireV013 is wire-v013.json.
type WireV013 struct {
	Format      string     `json:"format"`
	Version     int        `json:"version"`
	Kind        string     `json:"kind"`
	Description string     `json:"description"`
	Persons     []WireCase `json:"persons"`
}

func wireV013() (any, error) {
	out := WireV013{
		Format: Format, Version: 1, Kind: "wire-v013",
		Description: "What kit v0.13.0 adds beside the address book (SPEC section 11.19). persons: person settings documents, valid as wire-settings.json's persons are, with Wappie's notice credentials_revoked: a recovery of the account ended what it had opened or made in the app before. It has no workspace, item, label or hint, and its params are recovered_at and eight counts, every one present, from 0 to 1000000 and one at least above zero. A platform on a kit before v0.13.0 refuses the whole document.",
	}
	notice := func(mut func(*contract.Notice)) contract.Notice {
		n := contract.Notice{ID: "4821", Code: contract.NoticeCredentialsRevoked, At: at(-time.Hour), Version: 1,
			Params: mustRaw(contract.CredentialsRevokedParams{RecoveredAt: at(-time.Hour - 7*time.Second), Sessions: 2, APIKeys: 1, Assistants: 1,
				AIProviderKeys: 2, ServiceAccountsKept: 1})}
		if mut != nil {
			mut(&n)
		}
		return n
	}
	doc := func(app string, notices ...contract.Notice) json.RawMessage {
		data := contract.WappiePersonSettings{Notices: notices}
		if app == "mailie" {
			return mustRaw(personDoc(app, vecMailiePerson(func(s *contract.MailiePersonSettings) { s.Notices = notices }), nil))
		}
		return mustRaw(personDoc(app, data, nil))
	}
	with := func(mut func(*contract.Notice)) json.RawMessage { return doc("wappie", notice(mut)) }
	params := func(old, with string) func(*contract.Notice) {
		return func(n *contract.Notice) {
			if !strings.Contains(string(n.Params), old) {
				panic("no " + old)
			}
			n.Params = json.RawMessage(strings.Replace(string(n.Params), old, with, 1))
		}
	}
	counts := func(p contract.CredentialsRevokedParams) func(*contract.Notice) {
		p.RecoveredAt = at(-2 * time.Hour)
		return func(n *contract.Notice) { n.Params = mustRaw(p) }
	}
	inTeam := func(n contract.Notice) contract.Notice { n.WorkspaceID = ptr(v013Team); return n }
	const most = contract.MaxNoticeCount
	for _, c := range []struct {
		name  string
		raw   json.RawMessage
		valid bool
	}{
		{"a recovery that ended something", with(nil), true},
		{"the reference app's", doc(contract.ReferenceApp, notice(nil)), true},
		{"a second recovery folded in", with(func(n *contract.Notice) { n.Version = 2 }), true},
		{"every count at its most", with(counts(contract.CredentialsRevokedParams{Sessions: most, APIKeys: most, Assistants: most, AIConnections: most,
			AIProviderKeys: most, ServiceAccounts: most, ServiceAccountsKept: most, Invitations: most})), true},
		{"one invitation alone", with(counts(contract.CredentialsRevokedParams{Invitations: 1})), true},
		{"beside a notice of a number", doc("wappie", inTeam(wappieNotice(contract.NoticeNumberDeleted, 0)), notice(nil)), true},
		{"nothing ended: every count zero", with(counts(contract.CredentialsRevokedParams{})), false},
		{"a count over its most", with(counts(contract.CredentialsRevokedParams{Sessions: most + 1})), false},
		{"a negative count", with(params(`"sessions":2`, `"sessions":-2`)), false},
		{"a count with a fraction", with(params(`"sessions":2`, `"sessions":2.5`)), false},
		{"a count as a text", with(params(`"sessions":2`, `"sessions":"2"`)), false},
		{"a count null", with(params(`"ai_connections":0`, `"ai_connections":null`)), false},
		{"a count missing", with(params(`"ai_connections":0,`, ``)), false},
		{"a member more", with(params(`"sessions":2`, `"sessions":2,"actor":null`)), false},
		{"a count written Sessions", with(params(`"sessions":2`, `"Sessions":2`)), false},
		{"no recovered_at", with(params(`"recovered_at"`, `"at"`)), false},
		{"recovered_at null", with(func(n *contract.Notice) {
			n.Params = json.RawMessage(`{"recovered_at":null` + string(n.Params[strings.Index(string(n.Params), `,"sessions"`):]))
		}), false},
		{"another code's params", with(func(n *contract.Notice) { n.Params = mustRaw(contract.NumberMovedOutParams{}) }), false},
		{"in a workspace", with(func(n *contract.Notice) { n.WorkspaceID = ptr(v013Team) }), false},
		{"about an item", with(func(n *contract.Notice) { n.Item = ptr(vecNumber) }), false},
		{"with a label", with(func(n *contract.Notice) { n.Label = ptr("Vendas") }), false},
		{"with a hint", with(func(n *contract.Notice) { n.Hint = ptr("…5678") }), false},
		{"version 0", with(func(n *contract.Notice) { n.Version = 0 }), false},
		{"Wappie's code on Mailie", doc("mailie", notice(func(n *contract.Notice) { n.WorkspaceID, n.Item = ptr(v013Team), ptr(vecMailbox) })), false},
	} {
		if personValid(c.raw) != c.valid {
			return nil, fmt.Errorf("person %q: valid is not %v", c.name, c.valid)
		}
		out.Persons = append(out.Persons, wireCase(c.name, c.raw, c.valid))
	}
	return out, nil
}

func v013File(t *testing.T) WireV013 {
	t.Helper()
	var w WireV013
	read(t, "wire-v013.json", &w)
	if w.Format != Format || w.Version != 1 || w.Kind != "wire-v013" {
		t.Fatalf("header %q %d %q", w.Format, w.Version, w.Kind)
	}
	return w
}

func TestEveryV013VectorValidatesAsItSays(t *testing.T) {
	for _, c := range v013File(t).Persons {
		if personValid(c.Value) != c.Valid {
			t.Errorf("person %q: valid should be %v", c.Name, c.Valid)
		}
	}
}
