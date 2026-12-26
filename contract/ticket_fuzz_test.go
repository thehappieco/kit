package contract_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/thehappieco/kit/contract"
	"github.com/thehappieco/kit/jose"
)

// One text for one ticket: what parses is the prefix and the one spelling of
// 32 bytes, whose hash it gives.
func FuzzATicketHasOneSpelling(f *testing.F) {
	good := formatTicket(vecSecret())
	for _, s := range []string{good, good[:49], good + "\n", notCanonical(good), strings.ToUpper(good), formatToken(vecSelector, vecSecret()), ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		p, err := contract.ParseTicket(s)
		raw, derr := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, contract.TicketPrefix))
		one := derr == nil && len(raw) == 32 && formatTicket([32]byte(raw)) == s
		if one != (err == nil) {
			t.Fatalf("%q: %v", s, err)
		}
		if one && p.Hash() != contract.TicketHash([32]byte(raw)) || !one && p != (contract.ParsedTicket{}) {
			t.Fatalf("%q: another hash", s)
		}
	})
}

// What the platform, the app and the page take of a ticketed act's bodies is
// read again the same.
func FuzzATicketedActsBodiesReadAgainTheSame(f *testing.F) {
	ticket := formatTicket(vecSecret())
	for _, a := range contract.TicketActs("mailie") {
		f.Add(string(mustRaw(vecRedeem(a.Name, itemOf(a)))))
		f.Add(string(mustRaw(vecTicketAnswer("mailie", a.Name, itemOf(a)))))
		f.Add(string(mustRaw(doneOutcome(a.Name))))
	}
	f.Add(`{"ticket":"` + ticket + `","workspace_id":"` + vecTicketTeam + `","item_id":null,"password":"x","<":[1,{"a":null}]}`)
	f.Add(`{"ticket":"` + ticket + `"}`)
	f.Add(string(mustRaw(refusedOutcome(contract.CodeRateLimited))))
	f.Add(`{"url":"https://a.test\\@b.test/"}`)
	f.Fuzz(func(t *testing.T, s string) {
		raw := []byte(s)
		var redeem, redeem2 contract.TicketRedeem
		if json.Unmarshal(raw, &redeem) == nil && redeem.Validate() == nil {
			if again := mustRaw(redeem); json.Unmarshal(again, &redeem2) != nil || string(mustRaw(redeem2)) != string(again) {
				t.Fatalf("a redeem: %s", raw)
			}
		}
		var answer, answer2 contract.TicketAnswer
		if json.Unmarshal(raw, &answer) == nil && answer.Validate() == nil {
			if again := mustRaw(answer); json.Unmarshal(again, &answer2) != nil || string(mustRaw(answer2)) != string(again) {
				t.Fatalf("an answer: %s", raw)
			}
		}
		for _, act := range ticketActNames() {
			if c, err := contract.ReadTicketCall(act, raw); err == nil {
				// The form is the body less its three members, and none of
				// them is left in it.
				var form, whole map[string]json.RawMessage
				if json.Unmarshal(c.Form(), &form) != nil || json.Unmarshal(raw, &whole) != nil || len(form)+3 != len(whole) {
					t.Fatalf("a call's form: %s", raw)
				}
				for _, name := range []string{"ticket", "workspace_id", "item_id"} {
					if _, ok := form[name]; ok {
						t.Fatalf("a call's form keeps %s", name)
					}
				}
			}
			var o, o2 contract.TicketOutcome
			if json.Unmarshal(raw, &o) == nil && o.ValidateFor(act) == nil {
				again := mustRaw(o)
				if json.Unmarshal(again, &o2) != nil || o2.ValidateFor(act) != nil || string(mustRaw(o2)) != string(again) {
					t.Fatalf("an outcome: %s", raw)
				}
				if o.ValidateRead(act) != nil && (o.Code == nil || o.State != contract.TicketRefused) {
					t.Fatalf("an act's answer no read may give: %s", raw)
				}
			}
		}
	})
}

// Whatever claims id.'s key signs, the ones taken are exactly the asked
// for: written again they are the only text of them, up to order and space.
func FuzzAStatementIsTakenOnlyForWhatItWasAskedFor(f *testing.F) {
	key := vecSigningKey(1)
	keys := jose.NewKeyCache(func(context.Context) (*jose.KeySet, error) {
		return jose.ParseKeySet(mustRaw(jose.JWKS{Keys: []jose.JWK{key.Public().JWK()}}))
	}, nil)
	want := contract.SignInCheck{Issuer: vecIssuer, Audience: vecMailieAud, Sub: vecSub, TicketHash: contract.TicketHash(vecSecret())}
	good := string(mustRaw(contract.SignInStatement{Iss: want.Issuer, Aud: want.Audience, Sub: want.Sub, AuthTime: Now.Unix() - 1, TicketHash: want.TicketHash,
		Iat: Now.Unix(), Exp: Now.Unix() + 60, JTI: vecJTI}))
	f.Add(good)
	f.Add(strings.Replace(good, `"iss"`, `"Iss"`, 1))
	f.Add(strings.Replace(good, `{`, `{"aud":"x",`, 1))
	f.Add(strings.Replace(good, vecIssuer, `https:\/\/id.example.test`, 1))
	f.Fuzz(func(t *testing.T, payload string) {
		if !json.Valid([]byte(payload)) {
			return
		}
		text, err := jose.Sign(key, contract.SignInStatementType, json.RawMessage(payload))
		if err != nil {
			return
		}
		s, err := contract.ReadSignInStatement(t.Context(), keys, text, want, Now)
		if err != nil {
			if s != (contract.SignInStatement{}) || !errors.Is(err, contract.ErrSignInStatement) && !errors.Is(err, jose.ErrMalformed) {
				t.Fatalf("%v", err)
			}
			return
		}
		var members map[string]any
		if json.Unmarshal([]byte(payload), &members) != nil || len(members) != 8 ||
			members["iss"] != want.Issuer || members["aud"] != want.Audience || members["sub"] != want.Sub || members["ticket_hash"] != want.TicketHash ||
			s.Exp != s.Iat+60 || s.AuthTime > s.Iat {
			t.Fatalf("taken: %s", payload)
		}
	})
}
