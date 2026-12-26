package contract_test

// The kit's generator of wire-v016.json (kit v0.16.0, SPEC section 11.19):
// Mailie's mcp section, its six command kinds and their results, Wappie's end
// reason credentials_revoked, and the pause's exception for Mailie's MCP.
// Every case states the outcome the spec asks of it, and the generator fails
// rather than write a case whose outcome the code does not give.
//
// The file is frozen, so it refuses nothing that Mailie's sending (release 6
// of the platform's decision 0080) may make valid: a member or a switch it
// does not know has a made-up name, never sends or send; and what only today's
// lists refuse is held by TestWhatALaterReleaseMayAllowIsHeldHereAndInNoVector
// instead.

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thehappieco/kit/contract"
	"github.com/thehappieco/kit/vectors"
)

// The made-up ids of this file.
const (
	v016Team       = "0199c0de-0000-7000-8000-00000000000a"
	v016Personal   = "0199c0de-0000-7000-8000-00000000000b"
	v016Ana        = "0199c0de-0000-7000-8000-000000000001"
	v016Bia        = "0199c0de-0000-7000-8000-000000000002"
	v016Generation = "0199c0de-0000-7000-8000-0000000000e1"
	v016Command    = "0199c0de-0000-7000-8000-0000000000c1"
	v016Connection = "asp_00000000000000a1"
)

// WireV016 is wire-v016.json.
type WireV016 struct {
	Format      string        `json:"format"`
	Version     int           `json:"version"`
	Kind        string        `json:"kind"`
	Description string        `json:"description"`
	Sections    []WireCase    `json:"sections"`
	Commands    []CommandCase `json:"commands"`
	Results     []ResultCase  `json:"results"`
	// MailieMCPPauses are Mailie's MCP alone: nothing else of Mailie, and
	// nothing of another app, is judged this way.
	MailieMCPPauses []MailieMCPPause `json:"mailie_mcp_pauses"`
}

// MailieMCPPause is an assistant's call to Mailie's MCP in a workspace: the
// last entitlements document Mailie applied there (null for none), what it
// heard since and nothing after it (After: a reset, or a signed not_found for
// the workspace; null for nothing), Mailie's clock, and whether it serves the
// call or refuses it, in the tool's own answer, with api_paused.
type MailieMCPPause struct {
	Name     string          `json:"name"`
	Document json.RawMessage `json:"document"`
	After    *string         `json:"after"`
	Now      string          `json:"now"`
	Answer   string          `json:"answer"`
}

// mailieMCPAnswer is the platform's rule (its contract's section 15.5, "The
// exception: Mailie's MCP"), whatever the document's mode.
func mailieMCPAnswer(c MailieMCPPause) (string, error) {
	now, err := time.Parse(time.RFC3339, c.Now)
	if err != nil {
		return "", err
	}
	if string(c.Document) == "null" {
		return "refuse", nil
	}
	var d contract.EntitlementsDoc
	if err := json.Unmarshal(c.Document, &d); err != nil {
		return "", err
	}
	if err := d.Validate(); err != nil {
		return "", err
	}
	passed := slices.ContainsFunc(d.Timeline, func(s contract.TimelineStep) bool {
		return !s.At.After(now) && slices.Contains(s.Off, contract.SwitchAPI)
	})
	// With nothing heard since, whether a step fired is the freeze's to say
	// (wire-entitlements.json): no case here asks it.
	switch {
	case d.Switches.API == contract.SwitchOff:
		return "refuse", nil
	case c.After == nil:
		return "", fmt.Errorf("contractvec: pause %q asks what the freeze says", c.Name)
	case *c.After == "not_found", *c.After == "reset" && passed:
		return "refuse", nil
	case *c.After == "reset":
		return "serve", nil
	}
	return "", fmt.Errorf("contractvec: pause %q after %q", c.Name, *c.After)
}

func v016Switch(mut func(*contract.MailieMCPSwitch)) contract.MailieMCPSwitch {
	s := contract.MailieMCPSwitch{Switch: contract.SwitchAssistants, Default: true, Operator: "allow", Effective: true, Changeable: true}
	if mut != nil {
		mut(&s)
	}
	return s
}

func v016Row(mut func(*contract.MailieMCPConnection)) contract.MailieMCPConnection {
	c := contract.MailieMCPConnection{
		ID: v016Connection, Name: "Claude", VerifiedHost: "claude.ai", Status: "active",
		Consent: contract.MailieMCPConsent{Send: "off"}, Items: []contract.MailieMCPItem{{ID: "acc_1", Drafts: true}},
		CreatedAt: at(-75 * time.Hour), ExpiresAt: at(27*24*time.Hour - 3*time.Hour), Consenter: v016Ana, SeenBy: []string{},
	}
	if mut != nil {
		mut(&c)
	}
	return c
}

// v016Ended is a row that ended an hour ago.
func v016Ended(status, reason string) func(*contract.MailieMCPConnection) {
	return func(c *contract.MailieMCPConnection) {
		c.Status, c.EndedAt, c.EndReason = status, ptr(at(-time.Hour)), ptr(reason)
	}
}

func v016MCP(mut func(*contract.MailieMCPSettings)) contract.MailieMCPSettings {
	s := contract.MailieMCPSettings{
		ServerAllows: []string{contract.MailieAllowRead, contract.MailieAllowDrafts},
		Switches:     []contract.MailieMCPSwitch{v016Switch(nil)},
		Connections:  []contract.MailieMCPConnection{v016Row(nil)},
		Activity:     []contract.MailieMCPActivity{},
	}
	if mut != nil {
		mut(&s)
	}
	return s
}

func v016Section(mut func(*contract.MailieMCPSettings), head func(*contract.SettingsDoc)) json.RawMessage {
	return mustRaw(sectionDoc("mailie", contract.SectionMCP, v016MCP(mut), func(d *contract.SettingsDoc) {
		d.WorkspaceID = v016Team
		d.Accepts = []string{contract.OpMCPConnectionRevoke, contract.OpMCPConnectionSeen, contract.OpMCPSwitchOn, contract.OpMCPSwitchOff}
		if head != nil {
			head(d)
		}
	}))
}

// v016Cmd is one of Mailie's mcp commands, as the platform issues it.
func v016Cmd(kind string, mut func(*contract.Command)) contract.Command {
	return vecCmd("mailie", kind, func(c *contract.Command) {
		c.ID, c.Generation, c.WorkspaceID, c.Actor = v016Command, v016Generation, ptr(v016Team), v016Ana
		c.BasedOn.Docs = map[string]int64{v016Ana: 7}
		c.Params = json.RawMessage(vecParams["wappie"][kind])
		if c.Target.Row != "" {
			c.Target.Row = v016Connection
		}
		if c.Target.Switch != "" {
			c.Target.Switch = contract.SwitchAssistants
		}
		if mut != nil {
			mut(c)
		}
	})
}

// v016WappieMCP is Wappie's mcp data, with this file's ids.
func v016WappieMCP(mut func(*contract.MCPConnection)) contract.MCPSettings {
	return vecMCP(func(s *contract.MCPSettings) {
		s.SwitchedBy, s.RenewalsWaiting, s.LegacyTokens, s.Activity = ptr(v016Ana), []contract.RenewalsWaiting{}, []contract.LegacyToken{}, []contract.MCPActivity{}
		s.Connections[0].Consenter, s.Connections[0].SeenBy, s.Connections[0].Items = ptr(v016Ana), []string{}, []string{"dev_1"}
		if mut != nil {
			mut(&s.Connections[0])
		}
	})
}

// v016Kinds are the six, in the SPEC's order.
var v016Kinds = []string{
	contract.OpMCPConnectionRevoke, contract.OpMCPConnectionSeen, contract.OpMCPSwitchOn, contract.OpMCPSwitchOff,
	contract.OpMCPSendPause, contract.OpMCPSendResume,
}

func wireV016() (any, error) {
	out := WireV016{
		Format: Format, Version: 1, Kind: "wire-v016",
		Description: "What kit v0.16.0 adds (SPEC section 11.19). sections: settings documents, valid as wire-settings.json's sections are: Mailie's mcp section, the assistants' connections in one workspace; and Wappie's and the reference app's mcp and integrations with the end reason credentials_revoked, which a platform on an earlier kit refuses with its whole section. commands: Mailie's six kinds of that section as the platform serves them, signed with SecretA of signatures.json, valid as wire-commands.json's are. results: valid as wire-commands.json's are, for app's kind. mailie_mcp_pauses: Mailie's MCP ONLY, never its API keys or tokens nor another app: a call by an assistant in a workspace whose last applied entitlements document is document (null for none), after what Mailie heard since and nothing later (reset, or not_found, a signed not_found for the workspace; null for nothing), at Mailie's clock now, and what it does: serve, or refuse with api_paused in the tool's own answer. The document's mode changes nothing. Every id is made up.",
	}

	doc := v016Section
	mcp := func(mut func(*contract.MailieMCPSettings)) json.RawMessage { return doc(mut, nil) }
	row := func(mut func(*contract.MailieMCPConnection)) json.RawMessage {
		return mcp(func(s *contract.MailieMCPSettings) { s.Connections[0] = v016Row(mut) })
	}
	sw := func(mut func(*contract.MailieMCPSwitch)) json.RawMessage {
		return mcp(func(s *contract.MailieMCPSettings) { s.Switches[0] = v016Switch(mut) })
	}
	personal := func(mut func(*contract.MailieMCPSettings)) json.RawMessage {
		return doc(func(s *contract.MailieMCPSettings) {
			s.Switches = []contract.MailieMCPSwitch{}
			if mut != nil {
				mut(s)
			}
		}, func(d *contract.SettingsDoc) {
			d.WorkspaceID, d.Accepts = v016Personal, []string{contract.OpMCPConnectionRevoke, contract.OpMCPConnectionSeen}
		})
	}
	day := contract.MailieMCPActivity{Day: "2026-10-12", Connection: v016Connection, Drafts: 2}
	activity := func(rows ...contract.MailieMCPActivity) json.RawMessage {
		return mcp(func(s *contract.MailieMCPSettings) { s.Activity = rows })
	}
	base, busy := mcp(nil), activity(day)
	inTeam := func(d *contract.SettingsDoc) { d.WorkspaceID = v016Team }
	wappieMCP := func(app, status, reason string) json.RawMessage {
		return mustRaw(sectionDoc(app, contract.SectionMCP, v016WappieMCP(func(c *contract.MCPConnection) {
			c.Status, c.EndedAt, c.EndReason = status, ptr(at(-time.Hour)), ptr(reason)
		}), inTeam))
	}
	wappieAI := func(app, reason string) json.RawMessage {
		return mustRaw(sectionDoc(app, contract.SectionIntegrations, vecIntegrations(func(s *contract.IntegrationsSettings) {
			s.ProviderKeys = []contract.ProviderKey{}
			s.Integrations[0].CreatedBy, s.Integrations[0].Items = ptr(v016Ana), []string{"dev_1"}
			s.Integrations[0].Status, s.Integrations[0].EndedAt, s.Integrations[0].EndReason = "ended", ptr(at(-time.Hour)), ptr(reason)
		}), inTeam))
	}

	for _, c := range []settingsCase{
		// The section whole.
		{"a team's, with one connection, its switch never touched", base, true},
		{"a personal workspace's: no switch", personal(nil), true},
		{"nobody connected", mcp(func(s *contract.MailieMCPSettings) { s.Connections = []contract.MailieMCPConnection{} }), true},
		{"every kind accepted", doc(nil, func(d *contract.SettingsDoc) { d.Accepts = slices.Clone(v016Kinds) }), true},
		{"no kind accepted", doc(nil, func(d *contract.SettingsDoc) { d.Accepts = []string{} }), true},
		{"cut whole: truncated, and no connection", doc(func(s *contract.MailieMCPSettings) { s.Connections = []contract.MailieMCPConnection{} },
			func(d *contract.SettingsDoc) { d.Truncated = true }), true},
		{"paused: every call is answered api_paused", mcp(func(s *contract.MailieMCPSettings) { s.Paused = true }), true},
		{"every server_allows code, in its order", mcp(func(s *contract.MailieMCPSettings) { s.ServerAllows = contract.MailieServerAllows() }), true},
		{"server_allows with some of the codes left out", mcp(func(s *contract.MailieMCPSettings) {
			s.ServerAllows = []string{contract.MailieAllowRead, contract.MailieAllowOrganise, contract.MailieAllowListSend}
		}), true},
		{"server_allows empty: off for everyone, in a personal workspace", personal(func(s *contract.MailieMCPSettings) { s.ServerAllows = []string{} }), true},

		// The switch.
		{"switched off by an owner", mcp(func(s *contract.MailieMCPSettings) {
			s.Switches[0].Set, s.Switches[0].Effective = ptr(false), false
			s.SwitchedAt, s.SwitchedBy = ptr(at(-24*time.Hour)), ptr(v016Bia)
		}), true},
		{"switched on by an owner", mcp(func(s *contract.MailieMCPSettings) {
			s.Switches[0].Set, s.SwitchedAt, s.SwitchedBy = ptr(true), ptr(at(-24*time.Hour)), ptr(v016Bia)
		}), true},
		{"switched off by nobody left to name: a restore, or a closed account", mcp(func(s *contract.MailieMCPSettings) {
			s.Switches[0].Set, s.Switches[0].Effective, s.SwitchedAt = ptr(false), false, ptr(at(-24*time.Hour))
		}), true},
		{"denied by the operator before anybody chose, nothing allowed", mcp(func(s *contract.MailieMCPSettings) {
			s.ServerAllows = []string{}
			s.Switches[0].Operator, s.Switches[0].Effective, s.Switches[0].Changeable = "deny", false, false
		}), true},
		{"denied by the operator after an owner turned it on", mcp(func(s *contract.MailieMCPSettings) {
			s.Switches[0] = contract.MailieMCPSwitch{Switch: contract.SwitchAssistants, Set: ptr(true), Default: true, Operator: "deny"}
			s.SwitchedAt, s.SwitchedBy = ptr(at(-24*time.Hour)), ptr(v016Bia)
		}), true},
		{"denied by the operator after a change by nobody left to name", mcp(func(s *contract.MailieMCPSettings) {
			s.Switches[0] = contract.MailieMCPSwitch{Switch: contract.SwitchAssistants, Set: ptr(false), Default: true, Operator: "deny"}
			s.SwitchedAt = ptr(at(-24 * time.Hour))
		}), true},

		// The connections.
		{"a connection used, and seen by two owners", row(func(c *contract.MailieMCPConnection) {
			c.FirstUsedAt, c.LastUsedAt, c.SeenBy = ptr(at(-70*time.Hour)), ptr(at(-time.Hour)), []string{v016Ana, v016Bia}
		}), true},
		{"each way of sending, with and without notes, and sending paused", mcp(func(s *contract.MailieMCPSettings) {
			s.Connections = nil
			for i, send := range []string{"off", "confirm", "list"} {
				for j, on := range []bool{false, true} {
					s.Connections = append(s.Connections, v016Row(func(c *contract.MailieMCPConnection) {
						c.ID, c.Consent, c.SendPaused = fmt.Sprintf("asp_%015d%d", i, j), contract.MailieMCPConsent{Notes: on, Send: send}, on
					}))
				}
			}
		}), true},
		{"mailboxes it reads only, leaves drafts in, organises, and both", row(func(c *contract.MailieMCPConnection) {
			c.Items = []contract.MailieMCPItem{{ID: "acc_1"}, {ID: "acc_2", Drafts: true}, {ID: "acc_3", Organise: true}, {ID: "acc_4", Drafts: true, Organise: true}}
		}), true},
		{"each end reason with its status", mcp(func(s *contract.MailieMCPSettings) {
			s.Connections = nil
			for i, reason := range contract.MailieEndReasons() {
				status := "revoked"
				if reason == "expired" || reason == "idle" {
					status = "expired"
				}
				s.Connections = append(s.Connections, v016Row(func(c *contract.MailieMCPConnection) {
					v016Ended(status, reason)(c)
					c.ID = fmt.Sprintf("asp_%016d", i)
				}))
			}
		}), true},
		{"an ended connection that lists no mailbox", row(func(c *contract.MailieMCPConnection) {
			v016Ended("revoked", "access_lost")(c)
			c.Items = []contract.MailieMCPItem{}
		}), true},
		{"an ended connection that names a mailbox the snapshot no longer holds", row(func(c *contract.MailieMCPConnection) {
			v016Ended("revoked", "access_lost")(c)
			c.Items = []contract.MailieMCPItem{{ID: "acc_gone", Drafts: true}}
		}), true},

		// The activity.
		{"a day of drafts", busy, true},
		{"each count alone, and all of them", activity(
			contract.MailieMCPActivity{Day: "2026-10-06", Connection: v016Connection, Drafts: 1},
			contract.MailieMCPActivity{Day: "2026-10-07", Connection: v016Connection, Changes: 40},
			contract.MailieMCPActivity{Day: "2026-10-08", Connection: v016Connection, Sent: 1},
			contract.MailieMCPActivity{Day: "2026-10-09", Connection: v016Connection, Asked: 1},
			contract.MailieMCPActivity{Day: "2026-10-10", Connection: v016Connection, Refused: 1},
			contract.MailieMCPActivity{Day: "2026-10-11", Connection: v016Connection, Unknown: 1},
			contract.MailieMCPActivity{Day: "2026-10-12", Connection: v016Connection, Drafts: 2, Changes: 40, Sent: 3, Asked: 5, Refused: 1, Unknown: 1},
		), true},

		// The section refused.
		{"another producer", doc(nil, func(d *contract.SettingsDoc) { d.Producer = contract.ProducerWappie }), false},
		{"snapshot_seq null", doc(nil, func(d *contract.SettingsDoc) { d.SnapshotSeq = nil }), false},
		{"accepts naming another section's kind", doc(nil, func(d *contract.SettingsDoc) { d.Accepts = []string{contract.OpItemRename} }), false},
		{"accepts naming a kind twice", doc(nil, func(d *contract.SettingsDoc) {
			d.Accepts = []string{contract.OpMCPConnectionSeen, contract.OpMCPConnectionSeen}
		}), false},
		{"Wappie's data in Mailie's section", mustRaw(sectionDoc("mailie", contract.SectionMCP, v016WappieMCP(nil), inTeam)), false},
		{"Mailie's data in Wappie's section", mustRaw(sectionDoc("wappie", contract.SectionMCP, v016MCP(nil), inTeam)), false},
		{"a member the section does not know", edit(base, `"paused":false`, `"paused":false,"colour":"blue"`), false},
		{"paused missing", edit(base, `"paused":false,`, ""), false},
		{"paused null", edit(base, `"paused":false`, `"paused":null`), false},
		{"paused written Paused", edit(base, `"paused":false`, `"Paused":false`), false},
		{"paused twice", edit(base, `"paused":false`, `"paused":false,"paused":true`), false},
		{"server_allows missing", edit(base, `"server_allows":["read","drafts"],`, ""), false},
		{"server_allows null", edit(base, `"server_allows":["read","drafts"]`, `"server_allows":null`), false},
		{"server_allows out of its order", edit(base, `["read","drafts"]`, `["drafts","read"]`), false},
		{"server_allows naming a code twice", edit(base, `["read","drafts"]`, `["read","read"]`), false},
		{"server_allows naming an unknown code", edit(base, `["read","drafts"]`, `["read","teleport"]`), false},

		// The switch refused.
		{"switches null", edit(personal(nil), `"switches":[]`, `"switches":null`), false},
		{"a switch twice", mcp(func(s *contract.MailieMCPSettings) { s.Switches = append(s.Switches, s.Switches[0]) }), false},
		{"an unknown switch", sw(func(s *contract.MailieMCPSwitch) { s.Switch = "teleport" }), false},
		{"a switch with an unknown operator", sw(func(s *contract.MailieMCPSwitch) { s.Operator = "maybe" }), false},
		{"a switch the operator denies, effective", sw(func(s *contract.MailieMCPSwitch) { s.Operator, s.Changeable = "deny", false }), false},
		{"a switch the operator denies, changeable", sw(func(s *contract.MailieMCPSwitch) { s.Operator, s.Effective = "deny", false }), false},
		{"a switch with a member it does not know", edit(base, `"changeable":true`, `"changeable":true,"colour":"blue"`), false},
		{"a switch without its default", edit(base, `"default":true,`, ""), false},
		{"switched_at with no switch", personal(func(s *contract.MailieMCPSettings) { s.SwitchedAt = ptr(at(-time.Hour)) }), false},
		{"switched_at and switched_by with no switch", personal(func(s *contract.MailieMCPSettings) {
			s.SwitchedAt, s.SwitchedBy = ptr(at(-time.Hour)), ptr(v016Bia)
		}), false},
		{"switched_by with no time", mcp(func(s *contract.MailieMCPSettings) { s.SwitchedBy = ptr(v016Bia) }), false},
		{"switched_by that is no sub", mcp(func(s *contract.MailieMCPSettings) { s.SwitchedAt, s.SwitchedBy = ptr(at(-time.Hour)), ptr("bia") }), false},

		// A connection refused.
		{"connections null", edit(mcp(func(s *contract.MailieMCPSettings) { s.Connections = []contract.MailieMCPConnection{} }), `"connections":[]`, `"connections":null`), false},
		{"a connection twice", mcp(func(s *contract.MailieMCPSettings) { s.Connections = append(s.Connections, s.Connections[0]) }), false},
		{"a connection with a member it does not know", edit(base, `"send_paused":false`, `"send_paused":false,"colour":"blue"`), false},
		{"a connection's id that is no id", row(func(c *contract.MailieMCPConnection) { c.ID = "asp 1" }), false},
		{"a connection with no name", edit(base, `"name":"Claude"`, `"name":null`), false},
		{"a connection whose name is empty", row(func(c *contract.MailieMCPConnection) { c.Name = "" }), false},
		{"a connection whose name is an address", row(func(c *contract.MailieMCPConnection) { c.Name = "ana@example.com" }), false},
		{"a connection whose name holds a run of digits", row(func(c *contract.MailieMCPConnection) { c.Name = "Claude 5511999990000" }), false},
		{"a connection with no verified host", edit(base, `"verified_host":"claude.ai"`, `"verified_host":null`), false},
		{"a verified host that is a URL", row(func(c *contract.MailieMCPConnection) { c.VerifiedHost = "https://claude.ai" }), false},
		{"an unknown status", row(func(c *contract.MailieMCPConnection) { c.Status = "asleep" }), false},
		{"an unknown way of sending", row(func(c *contract.MailieMCPConnection) { c.Consent.Send = "always" }), false},
		{"a consent without notes", edit(base, `"notes":false,`, ""), false},
		{"an active connection that reaches no mailbox", row(func(c *contract.MailieMCPConnection) { c.Items = []contract.MailieMCPItem{} }), false},
		{"a connection's items null", edit(base, `"items":[{"id":"acc_1","drafts":true,"organise":false}]`, `"items":null`), false},
		{"a mailbox twice in a connection", row(func(c *contract.MailieMCPConnection) { c.Items = append(c.Items, c.Items[0]) }), false},
		{"a mailbox by its address", row(func(c *contract.MailieMCPConnection) { c.Items[0].ID = "ana@example.com" }), false},
		{"a mailbox without organise", edit(base, `,"organise":false`, ""), false},
		{"expires_at null", edit(base, `"expires_at":`+string(mustRaw(v016Row(nil).ExpiresAt)), `"expires_at":null`), false},
		{"first used, with no last use", row(func(c *contract.MailieMCPConnection) { c.FirstUsedAt = ptr(at(-time.Hour)) }), false},
		{"last used, with no first use", row(func(c *contract.MailieMCPConnection) { c.LastUsedAt = ptr(at(-time.Hour)) }), false},
		{"an active connection with ended_at", row(func(c *contract.MailieMCPConnection) { c.EndedAt = ptr(at(-time.Hour)) }), false},
		{"an active connection with an end reason", row(func(c *contract.MailieMCPConnection) { c.EndReason = ptr("console") }), false},
		{"a revoked connection with no ended_at", row(func(c *contract.MailieMCPConnection) { c.Status, c.EndReason = "revoked", ptr("console") }), false},
		{"a revoked connection with no end reason", row(func(c *contract.MailieMCPConnection) { c.Status, c.EndedAt = "revoked", ptr(at(-time.Hour)) }), false},
		{"an expired connection with no end reason", row(func(c *contract.MailieMCPConnection) { c.Status, c.EndedAt = "expired", ptr(at(-time.Hour)) }), false},
		{"a revoked connection that was idle", row(v016Ended("revoked", "idle")), false},
		{"an expired connection ended in the console", row(v016Ended("expired", "console")), false},
		{"an unknown end reason", row(v016Ended("revoked", "bored")), false},
		{"a connection of nobody", edit(base, `"consenter":"`+v016Ana+`"`, `"consenter":null`), false},
		{"a consenter that is no sub", row(func(c *contract.MailieMCPConnection) { c.Consenter = "ana" }), false},
		{"seen_by null", edit(base, `"seen_by":[]`, `"seen_by":null`), false},
		{"seen by one person twice", row(func(c *contract.MailieMCPConnection) { c.SeenBy = []string{v016Bia, v016Bia} }), false},

		// The activity refused.
		{"activity null", edit(base, `"activity":[]`, `"activity":null`), false},
		{"a day with no activity", activity(contract.MailieMCPActivity{Day: day.Day, Connection: day.Connection}), false},
		{"a count below 0", activity(contract.MailieMCPActivity{Day: day.Day, Connection: day.Connection, Drafts: 2, Sent: -1}), false},
		{"a day twice for one connection", activity(day, contract.MailieMCPActivity{Day: day.Day, Connection: day.Connection, Asked: 1}), false},
		{"a day that is no date", activity(contract.MailieMCPActivity{Day: "2026-10-32", Connection: day.Connection, Drafts: 1}), false},
		{"a day's row without one of its counts", edit(busy, `,"unknown":0`, ""), false},
		{"a day's row with a count it does not know", edit(busy, `"unknown":0`, `"unknown":0,"colours":0`), false},

		// Wappie's new end reason.
		{"Wappie's connection ended by a recovery", wappieMCP("wappie", "revoked", "credentials_revoked"), true},
		{"Wappie's AI integration ended by a recovery", wappieAI("wappie", "credentials_revoked"), true},
		{"the reference app's connection ended by a recovery", wappieMCP(contract.ReferenceApp, "revoked", "credentials_revoked"), true},
		{"the reference app's AI integration ended by a recovery", wappieAI(contract.ReferenceApp, "credentials_revoked"), true},
		{"credentials_revoked on a connection that is active", wappieMCP("wappie", "active", "credentials_revoked"), false},
		{"credentials_revoked in capitals", wappieMCP("wappie", "revoked", "CREDENTIALS_REVOKED"), false},
	} {
		if got := sectionValid(c.raw); got != c.valid {
			return nil, fmt.Errorf("contractvec: section %q is valid %v, the spec asks %v", c.name, got, c.valid)
		}
		out.Sections = append(out.Sections, wireCase(c.name, c.raw, c.valid))
	}

	params := func(p string) func(*contract.Command) {
		return func(c *contract.Command) { c.Params = json.RawMessage(p) }
	}
	member := func(c *contract.Command) { c.ActorRole = ptr(contract.RoleMember) }
	inPersonal := func(c *contract.Command) { c.WorkspaceID = ptr(v016Personal) }
	for _, c := range []struct {
		name  string
		c     contract.Command
		valid bool
	}{
		{"a connection ended", v016Cmd(contract.OpMCPConnectionRevoke, nil), true},
		{"a connection ended by a member, which Mailie judges", v016Cmd(contract.OpMCPConnectionRevoke, member), true},
		{"a connection ended in a personal workspace", v016Cmd(contract.OpMCPConnectionRevoke, inPersonal), true},
		{"a connection marked seen", v016Cmd(contract.OpMCPConnectionSeen, nil), true},
		{"assistants turned on again", v016Cmd(contract.OpMCPSwitchOn, nil), true},
		{"assistants turned on from their default", v016Cmd(contract.OpMCPSwitchOn, params(`{"before":{"set":null},"after":{"set":true}}`)), true},
		{"assistants turned off", v016Cmd(contract.OpMCPSwitchOff, nil), true},
		{"assistants turned off from their default", v016Cmd(contract.OpMCPSwitchOff, params(`{"before":{"set":null},"after":{"set":false}}`)), true},
		{"a connection's sending paused", v016Cmd(contract.OpMCPSendPause, nil), true},
		{"a connection's sending resumed", v016Cmd(contract.OpMCPSendResume, nil), true},
		{"a connection ended, with an expiry", v016Cmd(contract.OpMCPConnectionRevoke, func(c *contract.Command) { c.ExpiresAt = ptr(at(time.Minute)) }), false},
		{"a connection ended, changing a setting", v016Cmd(contract.OpMCPConnectionRevoke, params(`{"before":{"send_paused":false},"after":{"send_paused":true}}`)), false},
		{"a connection ended, repeating its id", v016Cmd(contract.OpMCPConnectionRevoke, func(c *contract.Command) { c.Confirm = ptr(v016Connection) }), false},
		{"a connection ended, naming a mailbox", v016Cmd(contract.OpMCPConnectionRevoke, func(c *contract.Command) { c.Target.Item = "acc_1" }), false},
		{"a connection ended, naming none", v016Cmd(contract.OpMCPConnectionRevoke, func(c *contract.Command) { c.Target.Row = "" }), false},
		{"a connection marked seen with no expiry", v016Cmd(contract.OpMCPConnectionSeen, func(c *contract.Command) { c.ExpiresAt = nil }), false},
		{"assistants turned on from on", v016Cmd(contract.OpMCPSwitchOn, params(`{"before":{"set":true},"after":{"set":true}}`)), false},
		{"assistants turned off from off", v016Cmd(contract.OpMCPSwitchOff, params(`{"before":{"set":false},"after":{"set":false}}`)), false},
		{"assistants turned off to their default", v016Cmd(contract.OpMCPSwitchOff, params(`{"before":{"set":true},"after":{"set":null}}`)), false},
		{"an unknown switch turned off", v016Cmd(contract.OpMCPSwitchOff, func(c *contract.Command) { c.Target.Switch = "teleport" }), false},
		{"sending paused from paused", v016Cmd(contract.OpMCPSendPause, params(`{"before":{"send_paused":true},"after":{"send_paused":true}}`)), false},
		{"sending resumed from not paused", v016Cmd(contract.OpMCPSendResume, params(`{"before":{"send_paused":false},"after":{"send_paused":false}}`)), false},
		{"a connection ended in another section", v016Cmd(contract.OpMCPConnectionRevoke, func(c *contract.Command) { c.Section = contract.SectionEmailAccounts }), false},
	} {
		ws := contract.KindTeam
		if *c.c.WorkspaceID == v016Personal {
			ws = contract.KindPersonal
		}
		raw := signed(c.c, SecretA)
		if got := commandValid("mailie", ws, raw); got != c.valid {
			return nil, fmt.Errorf("contractvec: command %q is valid %v, the spec asks %v", c.name, got, c.valid)
		}
		out.Commands = append(out.Commands, CommandCase{Name: c.name, App: "mailie", WorkspaceKind: ws, Value: raw, Valid: c.valid})
	}

	result := func(outcome, code string, mut func(*contract.CommandResult)) json.RawMessage {
		r := contract.CommandResult{ID: v016Command, Outcome: outcome, StateSeq: ptr(vecSeq + 1), At: at(time.Second)}
		if code != "" {
			r.Code, r.StateSeq = ptr(code), ptr(vecSeq)
		}
		if mut != nil {
			mut(&r)
		}
		return mustRaw(r)
	}
	type resultCase struct {
		name, kind string
		raw        json.RawMessage
		valid      bool
	}
	var results []resultCase
	for _, kind := range v016Kinds {
		k, _ := contract.CommandKindOf("mailie", kind)
		results = append(results,
			resultCase{kind + " ran", kind, result(contract.OutcomeRan, "", nil), true},
			resultCase{kind + " refused not_found", kind, result(contract.OutcomeRefused, contract.CodeNotFound, nil), true},
			resultCase{kind + " refused team_withheld", kind, result(contract.OutcomeRefused, contract.CodeTeamWithheld, nil), true})
		for _, code := range k.Refusals {
			results = append(results, resultCase{kind + " refused " + code, kind, result(contract.OutcomeRefused, code, nil), true})
		}
		results = append(results, resultCase{kind + " refused grant_needed, which it never answers", kind, result(contract.OutcomeRefused, contract.CodeGrantNeeded, nil), false})
	}
	results = append(results,
		resultCase{"assistants turned on, memberships to confirm again in 30 s", contract.OpMCPSwitchOn, result(contract.OutcomeRefused, contract.CodeMembershipsUnconfirmed,
			func(r *contract.CommandResult) { r.RetryAfter = ptr[int64](30) }), true},
		resultCase{"assistants turned on by an admin: owner_only", contract.OpMCPSwitchOn, result(contract.OutcomeRefused, contract.CodeOwnerOnly, nil), true},
		resultCase{"a connection ended, with a detail", contract.OpMCPConnectionRevoke, result(contract.OutcomeRan, "",
			func(r *contract.CommandResult) { r.Detail = &contract.ResultDetail{SessionsEnded: ptr[int64](1)} }), false},
		resultCase{"a connection ended, with no state_seq", contract.OpMCPConnectionRevoke, result(contract.OutcomeRan, "",
			func(r *contract.CommandResult) { r.StateSeq = nil }), false},
	)
	for _, c := range results {
		if got := resultValid("mailie", c.kind, c.raw); got != c.valid {
			return nil, fmt.Errorf("contractvec: result %q is valid %v, the spec asks %v", c.name, got, c.valid)
		}
		out.Results = append(out.Results, ResultCase{Name: c.name, App: "mailie", Kind: c.kind, Value: c.raw, Valid: c.valid})
	}

	// The pause. Both documents say observe, which pauses nothing else of
	// Mailie's.
	ent := func(timeline ...contract.TimelineStep) json.RawMessage {
		return mustRaw(vecEnt("mailie", func(d *contract.EntitlementsDoc) {
			active(d)
			d.Mode, d.Generation, d.WorkspaceID, d.ComputedAt = contract.ModeObserve, v016Generation, v016Team, at(-3*time.Hour)
			d.Storage.MeasuredThrough, d.Places.CountedAt = ptr(at(-4*time.Hour)), ptr(at(-4*time.Hour))
			d.Links = contract.EntitlementsLinks{
				Plan:    "https://console.thehappie.co/workspaces/" + v016Team + "/plan",
				Storage: "https://console.thehappie.co/workspaces/" + v016Team + "/storage",
			}
			if len(timeline) > 0 {
				d.Plan.PeriodEnd, d.Plan.EndsAt, d.Timeline = ptr(timeline[0].At), ptr(timeline[0].At), timeline
			}
		}))
	}
	all := []string{contract.SwitchAPI, contract.SwitchNewLinks, contract.SwitchSync, contract.SwitchSend}
	ending := ent(contract.TimelineStep{At: at(-time.Hour), Off: all})
	for _, c := range []MailieMCPPause{
		{Name: "an api step whose time passed, after a reset: whether it fired is unknown", Document: ending, After: ptr("reset"), Answer: "refuse"},
		{Name: "an api step whose time passed, after a signed not_found", Document: ending, After: ptr("not_found"), Answer: "refuse"},
		{Name: "api on with no such step, after a reset: the document still holds", Document: ent(), After: ptr("reset"), Answer: "serve"},
		{Name: "no applied document", Document: json.RawMessage("null"), Answer: "refuse"},
	} {
		c.Now = Now.Format(time.RFC3339)
		if got, err := mailieMCPAnswer(c); err != nil || got != c.Answer {
			return nil, fmt.Errorf("contractvec: pause %q is %q, the contract asks %q (%v)", c.Name, got, c.Answer, err)
		}
		out.MailieMCPPauses = append(out.MailieMCPPauses, c)
	}
	return out, nil
}

func v016File(t *testing.T) WireV016 {
	t.Helper()
	var w WireV016
	read(t, "wire-v016.json", &w)
	header(t, "wire-v016.json", w.Format, w.Version, w.Kind, "wire-v016")
	return w
}

func TestEveryV016VectorHolds(t *testing.T) {
	w := v016File(t)
	var sections, commands, results []bool
	for _, c := range w.Sections {
		if sectionValid(caseValue(c)) != c.Valid {
			t.Errorf("section %q: valid should be %v", c.Name, c.Valid)
		}
		sections = append(sections, c.Valid)
	}
	for _, c := range w.Commands {
		if commandValid(c.App, c.WorkspaceKind, c.Value) != c.Valid {
			t.Errorf("command %q: valid should be %v", c.Name, c.Valid)
		}
		commands = append(commands, c.Valid)
	}
	for _, c := range w.Results {
		if resultValid(c.App, c.Kind, c.Value) != c.Valid {
			t.Errorf("result %q: valid should be %v", c.Name, c.Valid)
		}
		results = append(results, c.Valid)
	}
	bothWays(t, "sections", sections)
	bothWays(t, "commands", commands)
	bothWays(t, "results", results)
	var answers []string
	for _, c := range w.MailieMCPPauses {
		if got, err := mailieMCPAnswer(c); err != nil || got != c.Answer {
			t.Errorf("pause %q: %q, %v, want %q", c.Name, got, err, c.Answer)
		}
		answers = append(answers, c.Answer)
	}
	if !slices.Equal(answers, []string{"refuse", "refuse", "serve", "refuse"}) {
		t.Errorf("the four cases answer %q", answers)
	}
}

// The file is public and frozen: every UUID in it is of its own made-up
// block, so no fixture shared with an older file brings another in.
func TestEveryIdOfTheV016VectorsIsMadeUp(t *testing.T) {
	raw, err := fs.ReadFile(vectors.FS, dir+"/wire-v016.json")
	if err != nil {
		t.Fatal(err)
	}
	ids := regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`).FindAllString(string(raw), -1)
	if len(ids) < 100 {
		t.Fatalf("%d ids", len(ids))
	}
	for _, id := range ids {
		if !strings.HasPrefix(id, "0199c0de-0000-7000-8000-0000000000") {
			t.Fatalf("%s is not one of this file's", id)
		}
	}
}

// The first section is the one the platform and Mailie agreed on, as they
// wrote it, member by member.
func TestMailiesMCPSectionIsTheAgreedOne(t *testing.T) {
	const agreed = `{"v": 1, "type": "settings", "app": "mailie", "section": "mcp", "producer": "mailie",
 "workspace_id": "0199c0de-0000-7000-8000-00000000000a", "state_seq": 1791892800000,
 "snapshot_seq": 1791892800000, "measured_at": "2026-10-13T12:00:00Z", "truncated": false,
 "accepts": ["mcp.connection_revoke", "mcp.connection_seen", "mcp.switch_on", "mcp.switch_off"],
 "data": {
  "server_allows": ["read", "drafts"], "paused": false,
  "switches": [{"switch": "assistants", "set": null, "default": true, "operator": "allow",
                "effective": true, "changeable": true}],
  "switched_at": null, "switched_by": null,
  "connections": [{"id": "asp_00000000000000a1", "name": "Claude", "verified_host": "claude.ai",
    "status": "active", "consent": {"notes": false, "send": "off"},
    "items": [{"id": "acc_1", "drafts": true, "organise": false}],
    "created_at": "2026-10-10T09:00:00Z", "first_used_at": null, "last_used_at": null,
    "expires_at": "2026-11-09T09:00:00Z", "ended_at": null, "end_reason": null,
    "consenter": "0199c0de-0000-7000-8000-000000000001", "seen_by": [], "send_paused": false}],
  "activity": []}}`
	first := v016File(t).Sections[0]
	if got, want := must(canonicalOf(first.Value)), must(canonicalOf([]byte(agreed))); got != want || !first.Valid {
		t.Fatalf("the first section:\n%s\nagreed:\n%s", got, want)
	}
	var d contract.SettingsDoc
	if err := contract.DecodeStrict([]byte(agreed), &d); err != nil {
		t.Fatal(err)
	}
	data, err := d.DecodeData()
	s, ok := data.(*contract.MailieMCPSettings)
	if err != nil || !ok || s.Connections[0].ID != v016Connection || s.Switches[0].Set != nil {
		t.Fatalf("%T %v", data, err)
	}
	// Wappie's section of the same name keeps its own type.
	w := sectionDoc("wappie", contract.SectionMCP, vecMCP(nil), nil)
	if data, err := w.DecodeData(); err != nil {
		t.Fatal(err)
	} else if _, ok := data.(*contract.MCPSettings); !ok {
		t.Fatalf("%T", data)
	}
}

// The lists as the platform's texts have them, written out: the vectors are
// made from the package, so this is what holds the package.
func TestTheWordsOfKitV016AreTheAgreedOnes(t *testing.T) {
	for name, c := range map[string]struct{ got, want []string }{
		"MailieServerAllows": {contract.MailieServerAllows(), []string{"read", "drafts", "organise", "notes", "confirm_send", "list_send"}},
		"MailieEndReasons": {contract.MailieEndReasons(), []string{"console", "app", "replaced", "reuse_detected", "access_lost",
			"member_disabled", "credentials_revoked", "restored", "member_removed", "service_disabled", "expired", "idle"}},
		"EndReasons":          {contract.EndReasons(), append(v015EndReasons(), "credentials_revoked")},
		"Mailie's switches":   {contract.MCPSwitches("mailie"), []string{"assistants"}},
		"Wappie's switches":   {contract.MCPSwitches("wappie"), []string{"text", "attachments", "drafts", "ai"}},
		"the reference app's": {contract.MCPSwitches(contract.ReferenceApp), []string{"text", "attachments", "drafts", "ai"}},
		"nobody's switches":   {contract.MCPSwitches("other"), nil},
	} {
		if !slices.Equal(c.got, c.want) {
			t.Errorf("%s: %q", name, c.got)
		}
	}
	for _, list := range [][]string{contract.MailieServerAllows(), contract.MailieEndReasons(), contract.EndReasons(), contract.MCPSwitches("mailie")} {
		list[0] = "changed"
	}
	if contract.MailieServerAllows()[0] != "read" || contract.MailieEndReasons()[0] != "console" || contract.EndReasons()[0] != "console" || contract.MCPSwitches("mailie")[0] != "assistants" {
		t.Error("a caller changed a list")
	}

	var got []string
	for _, k := range contract.CommandKinds("mailie") {
		if k.Section == contract.SectionMCP {
			got = append(got, fmt.Sprint(k.Kind, k.Tightening, k.Target, k.Confirm, k.Agreement, k.InProgress, k.Refusals))
		}
	}
	want := []string{
		"mcp.connection_revoke true [row]  never false []", "mcp.connection_seen false [row]  never false []",
		"mcp.switch_on false [switch]  never false [operator_off state_changed]", "mcp.switch_off true [switch]  never false []",
		"mcp.send_pause true [row]  never false []", "mcp.send_resume false [row]  never false [state_changed]",
	}
	for i := range got {
		got[i] = strings.Join(strings.Fields(got[i]), " ")
	}
	for i, w := range want {
		w = strings.Join(strings.Fields(w), " ")
		if len(got) != len(want) || strings.ReplaceAll(got[i], " ", "") != strings.ReplaceAll(w, " ", "") {
			t.Fatalf("the kinds:\n%s", strings.Join(got, "\n"))
		}
	}
}

// Each bound of the section's lists holds at its count, and one more is
// refused; and the largest section the bounds allow is over the call's 1 MiB,
// which is why Mailie cuts (SPEC section 11.19).
func TestEveryBoundOfMailiesMCPSectionHoldsAtItsCount(t *testing.T) {
	for name, c := range map[string]struct {
		most int
		of   func(n int) func(*contract.MailieMCPSettings)
	}{
		"connections": {500, func(n int) func(*contract.MailieMCPSettings) {
			return func(s *contract.MailieMCPSettings) {
				s.Connections = many(n, func(i int) contract.MailieMCPConnection {
					return v016Row(func(c *contract.MailieMCPConnection) { c.ID = fmt.Sprintf("asp_%016d", i) })
				})
			}
		}},
		"a connection's mailboxes": {1000, func(n int) func(*contract.MailieMCPSettings) {
			return func(s *contract.MailieMCPSettings) {
				s.Connections[0].Items = many(n, func(i int) contract.MailieMCPItem { return contract.MailieMCPItem{ID: fmt.Sprintf("acc_%d", i)} })
			}
		}},
		"who saw a connection": {5000, func(n int) func(*contract.MailieMCPSettings) {
			return func(s *contract.MailieMCPSettings) {
				s.Connections[0].SeenBy = many(n, func(i int) string { return fmt.Sprintf("0199c0de-0000-7000-8000-%012d", i) })
			}
		}},
		"days of activity": {5000, func(n int) func(*contract.MailieMCPSettings) {
			return func(s *contract.MailieMCPSettings) {
				s.Activity = many(n, func(i int) contract.MailieMCPActivity {
					return contract.MailieMCPActivity{Day: "2026-10-12", Connection: fmt.Sprintf("asp_%016d", i), Drafts: 1}
				})
			}
		}},
	} {
		for n, want := range map[int]bool{c.most: true, c.most + 1: false} {
			raw := v016Section(c.of(n), nil)
			if len(raw) > contract.SettingsBodyLimit {
				t.Errorf("%d %s: %d bytes, over the call's limit, so the count alone is not what is tested", n, name, len(raw))
			}
			if sectionValid(raw) != want {
				t.Errorf("%d %s: valid should be %v", n, name, want)
			}
		}
	}
}

// What today's kit refuses and Mailie's sending, or a later release, may
// allow: held here, where a later kit can change it, and in no frozen vector.
func TestWhatALaterReleaseMayAllowIsHeldHereAndInNoVector(t *testing.T) {
	base := v016Section(nil, nil)
	if !sectionValid(base) {
		t.Fatal("the base document")
	}
	for name, raw := range map[string]json.RawMessage{
		"sends in Mailie's section":            edit(base, `"activity":[]`, `"activity":[],"sends":[]`),
		"a switch send of Mailie's":            edit(base, `"switch":"assistants"`, `"switch":"send"`),
		"a token_effective on Mailie's switch": edit(base, `"changeable":true`, `"changeable":true,"token_effective":null`),
		"ticket_acts on Mailie's mcp":          edit(base, `"truncated":false`, `"truncated":false,"ticket_acts":[]`),
		"assistants among Wappie's switches":   edit(mustRaw(sectionDoc("wappie", contract.SectionMCP, vecMCP(nil), nil)), `"switch":"text"`, `"switch":"assistants"`),
		"one of Wappie's reasons in Mailie's":  v016Section(func(s *contract.MailieMCPSettings) { v016Ended("revoked", "reader")(&s.Connections[0]) }, nil),
		"one of Mailie's reasons in Wappie's": mustRaw(sectionDoc("wappie", contract.SectionMCP, vecMCP(func(s *contract.MCPSettings) {
			s.Connections[0].Status, s.Connections[0].EndReason = "revoked", ptr("restored")
		}), nil)),
	} {
		if sectionValid(raw) {
			t.Errorf("%s: valid", name)
		}
	}
	for _, kind := range []string{contract.OpMCPSwitchOn, contract.OpMCPSwitchOff} {
		if raw := signed(v016Cmd(kind, func(c *contract.Command) { c.Target.Switch = contract.SwitchText }), SecretA); commandValid("mailie", contract.KindTeam, raw) {
			t.Errorf("Mailie's %s of text", kind)
		}
		if raw := signed(vecCmd("wappie", kind, func(c *contract.Command) { c.Target.Switch = contract.SwitchAssistants }), SecretA); commandValid("wappie", contract.KindTeam, raw) {
			t.Errorf("Wappie's %s of assistants", kind)
		}
	}
	for _, kind := range []string{"outgoing.preview", "outgoing.approve", "outgoing.cancel", contract.OpMCPLegacyTokenRevoke} {
		if _, ok := contract.CommandKindOf("mailie", kind); ok {
			t.Errorf("%s is Mailie's", kind)
		}
	}
	ran := contract.CommandResult{ID: v016Command, Outcome: contract.OutcomeRan, StateSeq: ptr(vecSeq), At: at(0), Detail: &contract.ResultDetail{AlsoOff: &[]string{}}}
	if ran.ValidateFor("mailie", contract.OpMCPSwitchOff) == nil {
		t.Error("Mailie's switch_off with also_off")
	}
	refused := contract.CommandResult{ID: v016Command, Outcome: contract.OutcomeRefused, Code: ptr(contract.CodeSwitchOff), StateSeq: ptr(vecSeq), At: at(0)}
	if refused.ValidateFor("mailie", contract.OpMCPSwitchOn) == nil || refused.ValidateFor("wappie", contract.OpMCPSwitchOn) != nil {
		t.Error("switch_off as a refusal of switch_on is Wappie's alone")
	}

	// And the frozen file refuses none of it by name. ticket_acts, sends,
	// outgoing and the like appear nowhere in it.
	w := v016File(t)
	for _, word := range []string{`"sends"`, "outgoing.", "ticket_acts", "also_off", `"switch":"send"`, `"code":"switch_off"`} {
		for _, c := range w.Sections {
			if strings.Contains(string(mustRaw(c.Value)), word) {
				t.Errorf("section %q names %s", c.Name, word)
			}
		}
		for _, c := range w.Commands {
			if strings.Contains(string(mustRaw(c.Value)), word) {
				t.Errorf("command %q names %s", c.Name, word)
			}
		}
		for _, c := range w.Results {
			if strings.Contains(string(mustRaw(c.Value)), word) {
				t.Errorf("result %q names %s", c.Name, word)
			}
		}
	}
}

// What the document alone cannot say is not the kit's to refuse: which kind
// of workspace it is, whether a connection's time has passed, the order of
// its times, and which connection a day's activity belongs to.
func TestWhatTheKitLeavesToThePlatformInMailiesMCPSection(t *testing.T) {
	for name, raw := range map[string]json.RawMessage{
		"no switch in a workspace that may be a team": v016Section(func(s *contract.MailieMCPSettings) { s.Switches = []contract.MailieMCPSwitch{} }, nil),
		"active past its expiry":                      v016Section(func(s *contract.MailieMCPSettings) { s.Connections[0].ExpiresAt = at(-time.Hour) }, nil),
		"expires before it was made":                  v016Section(func(s *contract.MailieMCPSettings) { s.Connections[0].ExpiresAt = at(-1000 * time.Hour) }, nil),
		"activity of a connection cut from the list": v016Section(func(s *contract.MailieMCPSettings) {
			s.Activity = []contract.MailieMCPActivity{{Day: "2026-10-12", Connection: "asp_cut", Drafts: 1}}
		}, nil),
		"a default against the effective state": v016Section(func(s *contract.MailieMCPSettings) { s.Switches[0].Effective = false }, nil),
		"sending agreed where the server allows none": v016Section(func(s *contract.MailieMCPSettings) {
			s.Connections[0].Consent = contract.MailieMCPConsent{Notes: true, Send: "list"}
		}, nil),
	} {
		if !sectionValid(raw) {
			t.Errorf("%s: refused", name)
		}
	}
}
