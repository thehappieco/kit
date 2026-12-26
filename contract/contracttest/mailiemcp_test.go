package contracttest_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/thehappieco/kit/contract"
	"github.com/thehappieco/kit/contract/contracttest"
)

// Mailie's mcp section and its commands (SPEC section 11.19), end to end:
// the fake keeps the section, issues what its accepts names and nothing
// else, and takes Mailie's results, whose switch_off names nothing it turned
// off with it.
func TestMailiesMCPSectionAndItsCommandsGoThroughTheFake(t *testing.T) {
	h := newHarness(t, contracttest.Options{Apps: []contracttest.App{{ID: "mailie", Current: secretB}}})
	personal, err := h.p.AddAccount(anaSub)
	if err != nil {
		t.Fatal(err)
	}
	team, err := h.p.AddTeam("Loja", anaSub)
	if err != nil {
		t.Fatal(err)
	}
	c := h.p.Client("mailie")
	if _, err := c.Subscribe(t.Context(), anaSub); err != nil {
		t.Fatal(err)
	}
	seq := h.clock.Now().UnixMilli()
	section := func(ws string, accepts []string, switches ...contract.MailieMCPSwitch) contract.SettingsDoc {
		now := contract.T(h.clock.Now())
		data, err := json.Marshal(contract.MailieMCPSettings{
			ServerAllows: []string{contract.MailieAllowRead, contract.MailieAllowDrafts},
			Switches:     append([]contract.MailieMCPSwitch{}, switches...),
			Connections: []contract.MailieMCPConnection{{
				ID: "asp_1", Name: "Claude", VerifiedHost: "claude.ai", Status: "active", Consent: contract.MailieMCPConsent{Send: "off"},
				Items: []contract.MailieMCPItem{{ID: "acc_1", Drafts: true}}, CreatedAt: now, ExpiresAt: now, Consenter: anaSub, SeenBy: []string{},
			}},
			Activity: []contract.MailieMCPActivity{},
		})
		if err != nil {
			t.Fatal(err)
		}
		return contract.SettingsDoc{
			V: contract.SettingsV, Type: contract.SettingsType, App: "mailie", Section: contract.SectionMCP, Producer: contract.ProducerMailie,
			WorkspaceID: ws, StateSeq: seq, SnapshotSeq: &seq, MeasuredAt: now, Accepts: accepts, Data: data,
		}
	}
	assistants := contract.MailieMCPSwitch{Switch: contract.SwitchAssistants, Default: true, Operator: "allow", Effective: true, Changeable: true}
	for _, d := range []contract.SettingsDoc{
		section(team, []string{contract.OpMCPConnectionRevoke, contract.OpMCPSwitchOff}, assistants),
		section(personal, []string{contract.OpMCPConnectionRevoke}),
	} {
		if err := c.PutSettings(t.Context(), d); err != nil {
			t.Fatal(err)
		}
	}
	kept, ok := h.p.Settings("mailie", team, contract.SectionMCP)
	if data, err := kept.DecodeData(); !ok || err != nil {
		t.Fatal(err)
	} else if s, ok := data.(*contract.MailieMCPSettings); !ok || s.Connections[0].ID != "asp_1" {
		t.Fatalf("kept as %T", data)
	}

	off := contracttest.CommandSpec{Kind: contract.OpMCPSwitchOff, Workspace: team, Actor: anaSub, Target: contract.CommandTarget{Switch: contract.SwitchAssistants},
		Params: json.RawMessage(`{"before":{"set":null},"after":{"set":false}}`)}
	revoke := contracttest.CommandSpec{Kind: contract.OpMCPConnectionRevoke, Workspace: personal, Actor: anaSub, Target: contract.CommandTarget{Row: "asp_1"}}
	for _, spec := range []contracttest.CommandSpec{off, revoke} {
		if _, err := h.p.IssueCommand("mailie", spec); err != nil {
			t.Fatal(err)
		}
	}
	text, pause := off, revoke
	text.Target.Switch = contract.SwitchText
	if _, err := h.p.IssueCommand("mailie", text); !errors.Is(err, contracttest.ErrInvalid) {
		t.Errorf("Wappie's switch: %v", err)
	}
	pause.Kind, pause.Params = contract.OpMCPSendPause, json.RawMessage(`{"before":{"send_paused":false},"after":{"send_paused":true}}`)
	if _, err := h.p.IssueCommand("mailie", pause); !errors.Is(err, contracttest.ErrNotOffered) {
		t.Errorf("a kind accepts leaves out: %v", err)
	}

	_, cmds, _ := take(t, c, 0, secretB)
	if len(cmds) != 2 || cmds[0].ValidateIn(contract.KindTeam) != nil || cmds[1].ValidateIn(contract.KindPersonal) != nil {
		t.Fatalf("%+v", cmds)
	}
	fx := settingsFixture{h: h, c: c, team: team, personal: personal, seq: seq}
	also := ran(fx, cmds[0].ID)
	also.Detail = &contract.ResultDetail{AlsoOff: &[]string{}}
	post(t, fx, results(also), "rejected:"+contract.CodeInvalid)
	post(t, fx, results(ran(fx, cmds[0].ID), refused(fx, cmds[1].ID, contract.CodeNotFound, 0)), contract.OutcomeAccepted, contract.OutcomeAccepted)
}
