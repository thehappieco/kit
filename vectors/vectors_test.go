package vectors_test

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/thehappieco/kit/vectors"
)

// generatorPath matches the generators' directories (wappie/_generators,
// platform/_generators and platform/_generators-<commit>), which go:embed
// leaves out because their names start with an underscore.
var generatorPath = regexp.MustCompile(`(^|/)_generators[^/]*/`)

// Every file in the tree is in MANIFEST.sha256 with its hash, and every line
// of the manifest names a file that is there. The embedded files are checked
// through FS, the generators (which are not embedded) from the directory.
func TestManifest(t *testing.T) {
	raw, err := fs.ReadFile(vectors.FS, "MANIFEST.sha256")
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		sum, name, ok := strings.Cut(sc.Text(), "  ")
		if !ok || len(sum) != 64 {
			t.Fatalf("malformed manifest line %q", sc.Text())
		}
		listed[name] = sum
	}
	for name, want := range listed {
		var data []byte
		if generatorPath.MatchString(name) {
			data, err = os.ReadFile(name)
		} else {
			data, err = fs.ReadFile(vectors.FS, name)
		}
		if err != nil {
			t.Errorf("%s is listed and missing: %v", name, err)
			continue
		}
		if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != want {
			t.Errorf("%s does not match its manifest hash", name)
		}
	}
	for _, root := range []string{"wappie", "kit", "platform", "mailie"} {
		if err := fs.WalkDir(os.DirFS("."), root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			if _, ok := listed[path]; !ok {
				t.Errorf("%s is not in MANIFEST.sha256", path)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, generator := range []string{
		"wappie/_generators/run.sh",
		"platform/_generators/tools/vectors/main.go",
		"platform/_generators-4476bf4/tools/vectors/main.go",
		"platform/_generators-b5d9f69/tools/vectors/main.go",
		"platform/_generators-75b6b94/tools/vectors/main.go",
		"wappie/_generators/run-cloud.sh",
		"wappie/_generators/cloud/header-0x03.patch",
	} {
		if _, err := fs.Stat(vectors.FS, generator); err == nil {
			t.Errorf("the generators are embedded: %s", generator)
		}
	}
}

// Every case SPEC.md cites as `file#case-id` exists: a bare file name is
// under wappie/golden/, a file under mailie/golden/ or
// mailie/key-scheme-v1/ is named with its directory, and an id ending in *
// names at least one case. The
// platform's files name their cases instead (`platform/id-v1/kdf.json#the
// floor parameters`), and a case of theirs that carries an op is cited by op
// and name (`platform/id-v1/key-delivery.json#open/a sub in upper case`).
// THCSEAL's file holds two lists, and a case of it is cited by its list and
// name (`platform/thcseal-v1/thcseal-v1.json#invalid/version 2`), as is a
// case of the contract's files: by its list and its name
// (`platform/contract-v1/wire.json#events/a mailbox moved`), and in
// labels.json, whose cases have no name, by its list and its raw label or
// its hint (`platform/contract-v1/labels.json#clean/Loja 11912345678`).
func TestSpecCitations(t *testing.T) {
	spec, err := os.ReadFile("../SPEC.md")
	if err != nil {
		t.Fatal(err)
	}
	cite := regexp.MustCompile("`((?:kit/|wappie/golden/|mailie/golden/|mailie/key-scheme-v1/|platform/id-v1/|platform/address-book-v1/|platform/thcseal-v1/|platform/contract-v1/)?[a-z0-9-]+\\.json)#([^`]+)`")
	matches := cite.FindAllStringSubmatch(string(spec), -1)
	if len(matches) < 10 {
		t.Fatalf("only %d citations found", len(matches))
	}
	for _, m := range matches {
		file, id := m[1], m[2]
		if !strings.Contains(file, "/") {
			file = "wappie/golden/" + file
		}
		raw, err := fs.ReadFile(vectors.FS, file)
		if err != nil {
			t.Errorf("%s: %v", m[0], err)
			continue
		}
		type named struct {
			Name string `json:"name"`
		}
		var f struct {
			Cases []struct {
				ID   string `json:"id"`
				Op   string `json:"op"`
				Name string `json:"name"`
			} `json:"cases"`
			Valid   []named `json:"valid"`
			Invalid []named `json:"invalid"`
			// The contract's lists.
			Requests  []named `json:"requests"`
			Answers   []named `json:"answers"`
			Checks    []named `json:"answer_checks"`
			Secrets   []named `json:"secrets"`
			Documents []named `json:"documents"`
			Snapshots []named `json:"snapshots"`
			Events    []named `json:"events"`
			// The token part's lists (kit v0.9.0).
			Tokens  []named `json:"tokens"`
			Refused []named `json:"refused"`
			Headers []named `json:"authorization"`
			Keys    []named `json:"reading_keys"`
			Records []named `json:"records"`
			Feeds   []named `json:"feeds"`
			Applied []named `json:"applied"`
			Usage   []named `json:"usage"`
			Actions []named `json:"actions"`
			// The settings part's lists (kit v0.10.0).
			Sections []named `json:"sections"`
			Persons  []named `json:"persons"`
			Commands []named `json:"commands"`
			Results  []named `json:"results"`
			Batches  []named `json:"batches"`
			MACs     []named `json:"macs"`
			// The relink's lists, and the token feed's pages (kit v0.11.0).
			Pairings []named `json:"pairings"`
			Pages    []named `json:"pages"`
			// The entitlements and usage part's lists (kit v0.12.0).
			Gets       []named `json:"gets"`
			Sequences  []named `json:"sequences"`
			Versions   []named `json:"versions"`
			Links      []named `json:"links"`
			Resets     []named `json:"resets"`
			Freeze     []named `json:"freeze"`
			Caps       []named `json:"caps"`
			CodesAfter []named `json:"codes_after"`
			Places     []named `json:"places"`
			TrialStops []named `json:"trial_stops"`
			CapStops   []named `json:"cap_stops"`
			PlacedAt   []named `json:"placed_at"`
			Outcomes   []named `json:"link_outcomes"`
			Reports    []named `json:"reports"`
			Intake     []named `json:"intake"`
			Dates      []named `json:"dates"`
			Floors     []named `json:"floors"`
			Codes      []named `json:"codes"`
			Meet       []named `json:"meet"`
			Differ     []named `json:"differ"`
			NoCode     []named `json:"no_code"`
			Orders     []named `json:"orders"`
			Decisions  []named `json:"decisions"`
			Runs       []named `json:"runs"`
			// Kit v0.13.0's.
			Bodies []named `json:"bodies"`
			// Kit v0.15.0's.
			Tickets    []named `json:"tickets"`
			Redeems    []named `json:"redeems"`
			Statements []named `json:"statements"`
			Calls      []named `json:"calls"`
			Reads      []named `json:"reads"`
			Endings    []named `json:"outcomes"`
			Words      []named `json:"words"`
			// Kit v0.16.0's.
			Pauses []named `json:"mailie_mcp_pauses"`
			Clean  []struct {
				Raw string `json:"raw"`
			} `json:"clean"`
			Hints []struct {
				Hint string `json:"hint"`
			} `json:"hints"`
		}
		if err := json.Unmarshal(raw, &f); err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, c := range f.Cases {
			if strings.HasPrefix(file, "platform/id-v1/") || strings.HasPrefix(file, "platform/address-book-v1/") {
				c.ID = platformCaseID(c.Op, c.Name)
			}
			ids = append(ids, c.ID)
		}
		for _, c := range f.Valid {
			ids = append(ids, "valid/"+c.Name)
		}
		for _, c := range f.Invalid {
			ids = append(ids, "invalid/"+c.Name)
		}
		for list, cases := range map[string][]named{
			"requests": f.Requests, "answers": f.Answers, "answer_checks": f.Checks, "secrets": f.Secrets,
			"documents": f.Documents, "snapshots": f.Snapshots, "events": f.Events,
			"tokens": f.Tokens, "refused": f.Refused, "authorization": f.Headers, "reading_keys": f.Keys,
			"records": f.Records, "feeds": f.Feeds, "applied": f.Applied, "usage": f.Usage, "actions": f.Actions,
			"sections": f.Sections, "persons": f.Persons, "commands": f.Commands, "results": f.Results,
			"batches": f.Batches, "macs": f.MACs, "pairings": f.Pairings, "pages": f.Pages,
			"tickets": f.Tickets, "redeems": f.Redeems, "statements": f.Statements, "calls": f.Calls, "reads": f.Reads,
			"outcomes": f.Endings, "words": f.Words, "mailie_mcp_pauses": f.Pauses,
			"gets": f.Gets, "sequences": f.Sequences, "versions": f.Versions, "links": f.Links, "resets": f.Resets,
			"freeze": f.Freeze, "caps": f.Caps, "codes_after": f.CodesAfter, "places": f.Places, "trial_stops": f.TrialStops,
			"cap_stops": f.CapStops, "placed_at": f.PlacedAt, "link_outcomes": f.Outcomes, "reports": f.Reports, "intake": f.Intake, "dates": f.Dates, "floors": f.Floors,
			"codes": f.Codes, "meet": f.Meet, "differ": f.Differ, "no_code": f.NoCode, "orders": f.Orders,
			"decisions": f.Decisions, "runs": f.Runs, "bodies": f.Bodies,
		} {
			for _, c := range cases {
				ids = append(ids, list+"/"+c.Name)
			}
		}
		for _, c := range f.Clean {
			ids = append(ids, "clean/"+c.Raw)
		}
		for _, c := range f.Hints {
			ids = append(ids, "hints/"+c.Hint)
		}
		found := false
		for _, have := range ids {
			if have == id || (strings.HasSuffix(id, "*") && strings.HasPrefix(have, strings.TrimSuffix(id, "*"))) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("SPEC.md cites %s, which is not a case", m[0])
		}
	}
}

// Every row of a table in SPEC.md has as many cells as its header. GFM
// splits a table row on every '|' not escaped as '\|', inside code spans
// too, so a label such as `thehappie-id/v1/passkey-prf|` written unescaped
// in a table loses its '|' and the rest of its row on GitHub: the label a
// reader copies from the rendered spec would hash to another salt.
func TestSpecTables(t *testing.T) {
	spec, err := os.ReadFile("../SPEC.md")
	if err != nil {
		t.Fatal(err)
	}
	separators := func(row string) int {
		n := 0
		for i := 0; i < len(row); i++ {
			if row[i] == '|' && (i == 0 || row[i-1] != '\\') {
				n++
			}
		}
		return n
	}
	header, fenced, tables := 0, false, 0
	for i, line := range strings.Split(string(spec), "\n") {
		if strings.HasPrefix(line, "```") || strings.HasPrefix(line, "~~~") {
			fenced = !fenced
		}
		if fenced || !strings.HasPrefix(line, "|") {
			header = 0
			continue
		}
		if header == 0 {
			header = separators(line)
			tables++
			continue
		}
		if n := separators(line); n != header {
			t.Errorf("SPEC.md line %d: %d cell separators, the header has %d (escape a '|' in a cell as '\\|')", i+1, n, header)
		}
	}
	if tables < 5 {
		t.Fatalf("only %d tables found", tables)
	}
}

// platformCaseID is how the kit identifies and cites a case of the
// platform's format: its name, or op "/" name when it carries an op. The
// platform's key-delivery.json gives five names to two cases each, one with
// op "open" and one with op "seal"; passkey.json's must-fail cases carry an
// op too ("salt", "key" or "open"), under names that are also unique
// (PROVENANCE.md).
func platformCaseID(op, name string) string {
	if op != "" {
		return op + "/" + name
	}
	return name
}

// The platform's id-v1 files are the ones captured at the platform commits
// PROVENANCE.md records: the eight part-1 files at 5e66d84, the three part-2
// files at 4476bf4, the two part-3 files at b5d9f69 and the relying party
// rule's file at 75b6b94. Each has the sha256 recorded there, so a copy from
// another platform commit or an edit fails here even after `make manifest`
// has recorded it, and no tag can freeze other bytes as these. Then their
// header, ASCII only with exactly one final newline, unique case ids (the
// name, or op and name), and the number of cases and of must-fail cases per
// kind.
func TestPlatformVectorFiles(t *testing.T) {
	want := []struct {
		kind            string
		cases, mustFail int
		commit, sha256  string
	}{
		{"password-profile", 45, 23, "5e66d84", "47803646a66f8a20c5cdb02852b628a5716d1dc4854759367f7f10dba3c5294e"},
		{"kdf", 19, 16, "5e66d84", "89b6ffe8d32a65b7c63c88763d3aab5da3f9cf064e548d8cd6abba51df7d7483"},
		{"root-wrap", 31, 26, "5e66d84", "54aa88e9e89f143031b4acdc11ab01b31497c3d3a4ef3783ce121ba224733ee1"},
		{"recovery-code", 27, 15, "5e66d84", "c3c57217d0a491d84f374c95ff83c5c974126884d741501fef70969ec1ab19fa"},
		{"product-key", 20, 12, "5e66d84", "388cae00f034bef42f75e74a4a52f27ff7ff7409ed48b67ba3bc338326cb5601"},
		{"verifier", 10, 5, "5e66d84", "394e2bf399bd1a6a23b00e067d71a2f6da70cb2c69a5a2a542efd61322f5a5e4"},
		{"email", 46, 33, "5e66d84", "a0cffa73f07782d4feca2c3dea293f3e8de75164b3ee043106b0d6b0b3e0575d"},
		{"key-bundle", 59, 50, "5e66d84", "364b4c24046ca70b04dbbc04ead6417445f1aa8bede2c930068cbd1adfc61a6e"},
		{"key-delivery", 73, 64, "4476bf4", "2d7e322b1afc9e021f0fc4707e5fc666d9626608d082b22f2782ee2d4e4d40b2"},
		{"pkce", 18, 12, "4476bf4", "b58002e68fff370e5a9dcc49847b3d4a2b27cd2836a140eb5e1a169c9a9bd010"},
		{"password-stream-safe", 19, 11, "4476bf4", "6c0be5a1e236fab99e97cacbff527674b76f65a9a1c5b2630bdf8558465021cc"},
		{"passkey", 44, 35, "b5d9f69", "dca9707d800996f219b62a5fc09b56b693be98a0487494bebb4bd6ad2606e286"},
		{"client-extensions", 46, 37, "b5d9f69", "e5c6e6a4ac7dad59fbbd131f095721842d53432699fad72a7db82be6884afb3b"},
		{"rp-id-ends-in-number", 29, 17, "75b6b94", "b361d107e1f50d51cd146b6c74b9079676942ab8f01d7b2833d43ee437d33d56"},
	}
	entries, err := fs.ReadDir(vectors.FS, "platform/id-v1")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(want) {
		t.Errorf("platform/id-v1 holds %d files, want %d", len(entries), len(want))
	}
	total, failing := 0, 0
	for _, w := range want {
		path := "platform/id-v1/" + w.kind + ".json"
		raw, err := fs.ReadFile(vectors.FS, path)
		if err != nil {
			t.Error(err)
			continue
		}
		if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != w.sha256 {
			t.Errorf("%s is not the file captured at platform %s (PROVENANCE.md)", path, w.commit)
		}
		for i, c := range raw {
			if c >= 0x80 {
				t.Fatalf("%s: a non-ASCII byte at offset %d", path, i)
			}
		}
		if !bytes.HasSuffix(raw, []byte("}\n")) || bytes.HasSuffix(raw, []byte("\n\n")) {
			t.Errorf("%s does not end with exactly one newline", path)
		}
		var f struct {
			Format  string `json:"format"`
			Version int    `json:"version"`
			Kind    string `json:"kind"`
			Cases   []struct {
				Name  string `json:"name"`
				Op    string `json:"op"`
				Error string `json:"error"`
			} `json:"cases"`
		}
		if err := json.Unmarshal(raw, &f); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if f.Format != "thehappie-id/vectors" || f.Version != 1 || f.Kind != w.kind {
			t.Errorf("%s: header %q %d %q", path, f.Format, f.Version, f.Kind)
		}
		ids := map[string]bool{}
		bad := 0
		for _, c := range f.Cases {
			id := platformCaseID(c.Op, c.Name)
			if c.Name == "" || ids[id] {
				t.Errorf("%s: an empty or repeated case %q", path, id)
			}
			ids[id] = true
			if c.Error != "" {
				bad++
			}
		}
		if len(f.Cases) != w.cases || bad != w.mustFail {
			t.Errorf("%s: %d cases, %d must fail; want %d and %d", path, len(f.Cases), bad, w.cases, w.mustFail)
		}
		total += len(f.Cases)
		failing += bad
	}
	if total != 486 || failing != 356 {
		t.Errorf("%d cases, %d must fail; want 486 and 356", total, failing)
	}
}

// The address book's files (SPEC sections 11.21 and 11.23), which the kit writes:
// each has the sha256 PROVENANCE.md records, so an edit fails here even after
// `make manifest` has recorded it, and is ASCII with one final newline; then
// their header, unique case ids (op and name), and their counts.
func TestAddressBookVectorFiles(t *testing.T) {
	want := []struct {
		file, kind      string
		cases, mustFail int
		sha256          string
	}{
		{"keys.json", "address-book-keys", 63, 52, "c0702165ed970ddb7391abc9b798c4c55fce3a603a4ce122128aed67289c3f0a"},
		{"contents.json", "address-book-contents", 161, 135, "f4c97f2cf7cf60a4b362c06d176349afd83066598215bb7f7e13646a9e59143c"},
		{"reading.json", "address-book-reading", 85, 11, "a5ed958c1da9f396f5c183878be556764721cd634602c8e19ee0a60d835ec068"},
		{"matching.json", "address-book-matching", 130, 0, "20d36f24870dcc40483ae7e3067dbf7a8f86aabec297ae27b565ed215122f806"},
		{"sources.json", "address-book-sources", 23, 11, "bbd3c5ecedf57d3489434cb8154da06725bf9be367f4c4c985398b5ec2716e42"},
	}
	entries, err := fs.ReadDir(vectors.FS, "platform/address-book-v1")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(want) {
		t.Errorf("platform/address-book-v1 holds %d files, want %d", len(entries), len(want))
	}
	for _, w := range want {
		raw, err := fs.ReadFile(vectors.FS, "platform/address-book-v1/"+w.file)
		if err != nil {
			t.Error(err)
			continue
		}
		if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != w.sha256 {
			t.Errorf("%s is not the file PROVENANCE.md records", w.file)
		}
		if bytes.ContainsFunc(raw, func(r rune) bool { return r >= 0x80 }) {
			t.Errorf("%s holds a non-ASCII byte", w.file)
		}
		if !bytes.HasSuffix(raw, []byte("}\n")) {
			t.Errorf("%s does not end with exactly one newline", w.file)
		}
		var f struct {
			Format  string `json:"format"`
			Version int    `json:"version"`
			Kind    string `json:"kind"`
			Cases   []struct {
				Name  string `json:"name"`
				Op    string `json:"op"`
				Error string `json:"error"`
			} `json:"cases"`
		}
		if err := json.Unmarshal(raw, &f); err != nil {
			t.Fatalf("%s: %v", w.file, err)
		}
		if f.Format != "thehappie-id/vectors" || f.Version != 1 || f.Kind != w.kind {
			t.Errorf("%s: header %q %d %q", w.file, f.Format, f.Version, f.Kind)
		}
		ids := map[string]bool{}
		bad := 0
		for _, c := range f.Cases {
			id := platformCaseID(c.Op, c.Name)
			if c.Name == "" || c.Op == "" || ids[id] {
				t.Errorf("%s: a case without its op or name, or repeated: %q", w.file, id)
			}
			ids[id] = true
			if c.Error != "" {
				bad++
			}
		}
		if len(f.Cases) != w.cases || bad != w.mustFail {
			t.Errorf("%s: %d cases, %d must fail; want %d and %d", w.file, len(f.Cases), bad, w.cases, w.mustFail)
		}
	}
}

// Wappie's platform-wrap files (SPEC section 6.8) are the ones captured from
// Wappie's console at the commit PROVENANCE.md records, with the header
// patch recorded there: each has the sha256 recorded there, so an edit or
// a capture from another commit fails here even after `make manifest` has
// recorded it. The golden files have their counts of cases and of
// must-fail cases; the console's own file its 3 vectors, 15 open refusals
// and 5 seal refusals.
func TestWappiePlatformWrapFiles(t *testing.T) {
	for _, w := range []struct {
		path            string
		cases, mustFail int
		sha256          string
	}{
		{"wappie/golden/platform-wrap-go.json", 55, 31, "e3d5e918fbb239d59e01e22dcffa94ad5e3da111425fe1f386b215f8a1b9e933"},
		{"wappie/golden/platform-wrap-ts.json", 22, 10, "cfb7390af38d26e63acf03004628c9af29595bc47069ce4808bd654e0cd5eb37"},
	} {
		raw, err := fs.ReadFile(vectors.FS, w.path)
		if err != nil {
			t.Fatal(err)
		}
		if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != w.sha256 {
			t.Errorf("%s is not the file captured from the console (PROVENANCE.md)", w.path)
		}
		var f struct {
			Format string `json:"format"`
			Module string `json:"module"`
			Cases  []struct {
				ID    string `json:"id"`
				Error string `json:"error"`
			} `json:"cases"`
		}
		if err := json.Unmarshal(raw, &f); err != nil {
			t.Fatal(err)
		}
		bad := 0
		for _, c := range f.Cases {
			if c.Error != "" {
				bad++
			}
		}
		if f.Format != "thehappieco-kit-vectors/1" || f.Module != "wappie.platform_wrap" || len(f.Cases) != w.cases || bad != w.mustFail {
			t.Errorf("%s: %q %q, %d cases, %d must fail; want %d and %d", w.path, f.Format, f.Module, len(f.Cases), bad, w.cases, w.mustFail)
		}
	}
	const legacy = "wappie/legacy/platform-wrap-vectors.json"
	raw, err := fs.ReadFile(vectors.FS, legacy)
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != "fb96f29339e3e9855d3835ef21d3742837f9f760d7748fbce35430ce8b084ec7" {
		t.Errorf("%s is not the file captured from the console (PROVENANCE.md)", legacy)
	}
	var f struct {
		Vectors      []json.RawMessage `json:"vectors"`
		OpenRefusals []json.RawMessage `json:"open_refusals"`
		SealRefusals []json.RawMessage `json:"seal_refusals"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Vectors) != 3 || len(f.OpenRefusals) != 15 || len(f.SealRefusals) != 5 {
		t.Errorf("%s: %d vectors, %d and %d refusals; want 3, 15 and 5", legacy, len(f.Vectors), len(f.OpenRefusals), len(f.SealRefusals))
	}
}

// THCSEAL's file (SPEC sections 12.3 and 14) is the platform's, captured at
// the commit PROVENANCE.md records: it has the sha256 recorded there, so a
// copy from another commit or an edit fails here even after `make manifest`
// has recorded it. Then its directory holds only it; it is ASCII with
// exactly one final newline; and it has 5 valid and 21 invalid cases, 12 of
// them decrypt, 8 malformed and 1 provider_mismatch, under unique names.
// thcseal's own tests open and refuse every case.
func TestTHCSEALVectorFile(t *testing.T) {
	const path = "platform/thcseal-v1/thcseal-v1.json"
	raw, err := fs.ReadFile(vectors.FS, path)
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != "8d4c96590d60d076f1eb40c68a67fed5aae876311200e1ea87916881e63df86a" {
		t.Errorf("%s is not the file captured at platform d32b663 (PROVENANCE.md)", path)
	}
	entries, err := fs.ReadDir(vectors.FS, "platform/thcseal-v1")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("platform/thcseal-v1 holds %d files, want 1", len(entries))
	}
	for i, c := range raw {
		if c >= 0x80 {
			t.Fatalf("%s: a non-ASCII byte at offset %d", path, i)
		}
	}
	if !bytes.HasSuffix(raw, []byte("}\n")) || bytes.HasSuffix(raw, []byte("\n\n")) {
		t.Errorf("%s does not end with exactly one newline", path)
	}
	var f struct {
		Provider string `json:"provider"`
		Valid    []struct {
			Name string `json:"name"`
		} `json:"valid"`
		Invalid []struct {
			Name  string `json:"name"`
			Error string `json:"error"`
		} `json:"invalid"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	names, errs := map[string]bool{}, map[string]int{}
	for _, c := range f.Valid {
		if c.Name == "" || names["valid/"+c.Name] {
			t.Errorf("%s: an empty or repeated valid case %q", path, c.Name)
		}
		names["valid/"+c.Name] = true
	}
	for _, c := range f.Invalid {
		if c.Name == "" || names["invalid/"+c.Name] {
			t.Errorf("%s: an empty or repeated invalid case %q", path, c.Name)
		}
		names["invalid/"+c.Name] = true
		errs[c.Error]++
	}
	if f.Provider != "localkek (0x7f)" || len(f.Valid) != 5 || len(f.Invalid) != 21 ||
		errs["decrypt"] != 12 || errs["malformed"] != 8 || errs["provider_mismatch"] != 1 || len(errs) != 3 {
		t.Errorf("%s: provider %q, %d valid, %d invalid %v; want localkek (0x7f), 5 and 21 (12 decrypt, 8 malformed, 1 provider_mismatch)", path, f.Provider, len(f.Valid), len(f.Invalid), errs)
	}
}

// Mailie's golden file (SPEC section 6.8 and Appendix D) is the one the
// kit's generator wrote at the commit PROVENANCE.md records: it has the
// sha256 recorded there, so an edit or a file from a changed generator
// fails here even after `make manifest` has recorded it; make
// vectors-mailie-regen writes it again byte for byte. Its directory holds
// it and the feed challenge's (below); it is ASCII with exactly one final
// newline; and it has 60 cases, 36 of them must fail, 7 of those across the
// two products, under unique ids.
func TestMailiePlatformWrapFile(t *testing.T) {
	const path = "mailie/golden/platform-wrap-go.json"
	raw, err := fs.ReadFile(vectors.FS, path)
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != "1546933624b0355cba4657467552570e20ae6ac7b62735ce0ac4ac316beda864" {
		t.Errorf("%s is not the file PROVENANCE.md records", path)
	}
	entries, err := fs.ReadDir(vectors.FS, "mailie/golden")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Errorf("mailie/golden holds %d files, want 2", len(entries))
	}
	for i, c := range raw {
		if c >= 0x80 {
			t.Fatalf("%s: a non-ASCII byte at offset %d", path, i)
		}
	}
	if !bytes.HasSuffix(raw, []byte("}\n")) || bytes.HasSuffix(raw, []byte("\n\n")) {
		t.Errorf("%s does not end with exactly one newline", path)
	}
	var f struct {
		Format  string `json:"format"`
		Module  string `json:"module"`
		Profile string `json:"profile"`
		Cases   []struct {
			ID    string `json:"id"`
			Error string `json:"error"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	ids, bad, cross := map[string]bool{}, 0, 0
	for _, c := range f.Cases {
		if c.ID == "" || ids[c.ID] {
			t.Errorf("%s: an empty or repeated id %q", path, c.ID)
		}
		ids[c.ID] = true
		if c.Error != "" {
			bad++
			if strings.Contains(c.ID, "/cross-product/") {
				cross++
			}
		}
	}
	if f.Format != "thehappieco-kit-vectors/1" || f.Module != "mailie.platform_wrap" || f.Profile != "mailie" || len(f.Cases) != 60 || bad != 36 || cross != 7 {
		t.Errorf("%s: %q %q %q, %d cases, %d must fail, %d across products; want 60, 36 and 7", path, f.Format, f.Module, f.Profile, len(f.Cases), bad, cross)
	}
}

// The feed challenge's file (SPEC Appendix D) is the kit's own, written by
// profiles/mailie's tests, which write it again byte for byte and run every
// case: it has the sha256 PROVENANCE.md records, is ASCII with exactly one
// final newline, and has its counts of cases and of must-fail cases under
// unique ids.
func TestMailieFeedChallengeFile(t *testing.T) {
	const (
		path            = "mailie/golden/feed-challenge-go.json"
		sum             = "2bd49de338dbeacc6405d5eb98bd2aaff3d843141ccb8d138cb9361eadcf3132"
		cases, mustFail = 130, 107
	)
	raw, err := fs.ReadFile(vectors.FS, path)
	if err != nil {
		t.Fatal(err)
	}
	if got := sha256.Sum256(raw); hex.EncodeToString(got[:]) != sum {
		t.Errorf("%s is not the file PROVENANCE.md records", path)
	}
	if bytes.ContainsFunc(raw, func(r rune) bool { return r >= 0x80 }) {
		t.Errorf("%s holds a byte outside ASCII", path)
	}
	if !bytes.HasSuffix(raw, []byte("}\n")) || bytes.HasSuffix(raw, []byte("\n\n")) {
		t.Errorf("%s does not end with exactly one newline", path)
	}
	var f struct {
		Format  string `json:"format"`
		Module  string `json:"module"`
		Profile string `json:"profile"`
		Cases   []struct {
			ID    string `json:"id"`
			Error string `json:"error"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	ids, bad := map[string]bool{}, 0
	for _, c := range f.Cases {
		if c.ID == "" || ids[c.ID] {
			t.Errorf("%s: an empty or repeated id %q", path, c.ID)
		}
		ids[c.ID] = true
		if c.Error != "" {
			bad++
		}
	}
	if f.Format != "thehappieco-kit-vectors/1" || f.Module != "mailie.feed_challenge" || f.Profile != "mailie" || len(f.Cases) != cases || bad != mustFail {
		t.Errorf("%s: %q %q %q, %d cases, %d must fail; want %d and %d", path, f.Format, f.Module, f.Profile, len(f.Cases), bad, cases, mustFail)
	}
}

// Mailie's key-scheme files (SPEC Appendix D) are Mailie's own, captured at
// github.com/thehappieco/mailie c9c79cf (PROVENANCE.md): each has the sha256
// recorded there, so an edit or a capture from another commit fails here
// even after `make manifest` has recorded it; profiles/mailie writes them
// again byte for byte (TestTheKitWritesMailiesKeySchemeVectorsAgain) and make
// vectors-mailie-check has Mailie's own generator write them. Their
// directory holds exactly these four; each ends with exactly one newline and
// is in the kit's format, under Mailie's profile and the module named, with
// its counts of cases and of must-fail cases under unique ids: 248 and 150
// in all. Only account-go.json holds bytes outside ASCII, the addresses its
// normalisation cases spell in UTF-8.
func TestMailieKeySchemeFiles(t *testing.T) {
	want := []struct {
		name, module    string
		cases, mustFail int
		ascii           bool
		sha256          string
	}{
		{"account-go.json", "account", 104, 60, false, "2e75516cb5246a0e30db3e940a0c5dff53a449e83b003ed8bb33a1fefdacf6be"},
		{"grant-go.json", "seal", 107, 69, true, "fd6ce1d1ef9d415b756517e939328e56ee819c549e452818453ed6cca8362844"},
		{"platform-wrap-go.json", "platformwrap", 31, 18, true, "f8bd4a8fa6f74697e93ec19d1dba41f38915953319964076a603333808801a68"},
		{"browser-vault-go.json", "browser_account", 6, 3, true, "1988b3bcb61161ace08ee99caa23267f16c692b68cfd02f40f472942b88b7ee3"},
	}
	entries, err := fs.ReadDir(vectors.FS, "mailie/key-scheme-v1")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(want) {
		t.Errorf("mailie/key-scheme-v1 holds %d files, want %d", len(entries), len(want))
	}
	total, failing := 0, 0
	for _, w := range want {
		path := "mailie/key-scheme-v1/" + w.name
		raw, err := fs.ReadFile(vectors.FS, path)
		if err != nil {
			t.Error(err)
			continue
		}
		if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != w.sha256 {
			t.Errorf("%s is not the file captured at Mailie c9c79cf (PROVENANCE.md)", path)
		}
		if ascii := !bytes.ContainsFunc(raw, func(r rune) bool { return r >= 0x80 }); ascii != w.ascii {
			t.Errorf("%s: ASCII only is %v, want %v", path, ascii, w.ascii)
		}
		if !bytes.HasSuffix(raw, []byte("}\n")) || bytes.HasSuffix(raw, []byte("\n\n")) {
			t.Errorf("%s does not end with exactly one newline", path)
		}
		var f struct {
			Format      string `json:"format"`
			Module      string `json:"module"`
			Profile     string `json:"profile"`
			GeneratedBy struct {
				Source    string `json:"source"`
				Toolchain string `json:"toolchain"`
			} `json:"generated_by"`
			Cases []struct {
				ID    string `json:"id"`
				Error string `json:"error"`
			} `json:"cases"`
		}
		if err := json.Unmarshal(raw, &f); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		ids, bad := map[string]bool{}, 0
		for _, c := range f.Cases {
			if c.ID == "" || ids[c.ID] {
				t.Errorf("%s: an empty or repeated id %q", path, c.ID)
			}
			ids[c.ID] = true
			if c.Error != "" {
				bad++
			}
		}
		if f.Format != "thehappieco-kit-vectors/1" || f.Module != w.module || f.Profile != "mailie" ||
			f.GeneratedBy.Source != "github.com/thehappieco/mailie internal/keyscheme" || f.GeneratedBy.Toolchain != "go1.27.2" ||
			len(f.Cases) != w.cases || bad != w.mustFail {
			t.Errorf("%s: %q %q %q %+v, %d cases, %d must fail; want %d and %d", path, f.Format, f.Module, f.Profile, f.GeneratedBy, len(f.Cases), bad, w.cases, w.mustFail)
		}
		total += len(f.Cases)
		failing += bad
	}
	if total != 248 || failing != 150 {
		t.Errorf("%d cases, %d must fail; want 248 and 150", total, failing)
	}
}

// The contract's files (SPEC sections 11.17 to 11.22): the first four are
// the platform's, captured at the commits PROVENANCE.md records, and the
// five of kit v0.9.0 and the three of kit v0.10.0 the kit's own, written
// from the platform's design at 509cc65, the two of kit v0.11.0 the kit's
// own too, written from the platform's spec of the relink (14.13) at
// 958c3b4 and its logs, the nine of kit v0.12.0 the kit's own, written from
// the platform's spec section 15 at cfbd3eb, and so are the two of kit
// v0.13.0 and the one of kit v0.14.0. Each has the sha256 recorded there, so
// a copy from another commit or an edit fails here even after `make manifest`
// has recorded it. Their directory holds exactly these; each is valid UTF-8
// ending with exactly one newline, ASCII only where it says so, in the
// platform's contract format with its kind, and with its counts of cases, of
// each check's result and of the cases that must be refused, under unique
// names. contract's own tests run every case and write every file again byte
// for byte.
func TestPlatformContractVectorFiles(t *testing.T) {
	type named struct {
		Name   string `json:"name"`
		Valid  *bool  `json:"valid"`
		Result string `json:"result"`
		Step   int    `json:"step"`
		Action string `json:"action"`
		Answer string `json:"answer"`
	}
	type file struct {
		Format    string  `json:"format"`
		Version   int     `json:"version"`
		Kind      string  `json:"kind"`
		Label     string  `json:"label"`
		Requests  []named `json:"requests"`
		Answers   []named `json:"answers"`
		Checks    []named `json:"answer_checks"`
		Secrets   []named `json:"secrets"`
		Documents []named `json:"documents"`
		Snapshots []named `json:"snapshots"`
		Events    []named `json:"events"`
		Tokens    []named `json:"tokens"`
		Refused   []named `json:"refused"`
		Headers   []named `json:"authorization"`
		Keys      []named `json:"reading_keys"`
		Records   []named `json:"records"`
		Feeds     []named `json:"feeds"`
		Applied   []named `json:"applied"`
		Usage     []named `json:"usage"`
		Actions   []named `json:"actions"`
		Sections  []named `json:"sections"`
		Persons   []named `json:"persons"`
		Commands  []named `json:"commands"`
		Results   []named `json:"results"`
		Batches   []named `json:"batches"`
		MACs      []named `json:"macs"`
		Pairings  []named `json:"pairings"`
		Pages     []named `json:"pages"`
		// Kit v0.12.0's lists: the entitlements and usage part.
		Gets       []named `json:"gets"`
		Sequences  []named `json:"sequences"`
		Versions   []named `json:"versions"`
		Links      []named `json:"links"`
		Resets     []named `json:"resets"`
		Freeze     []named `json:"freeze"`
		Caps       []named `json:"caps"`
		CodesAfter []named `json:"codes_after"`
		Places     []named `json:"places"`
		TrialStops []named `json:"trial_stops"`
		CapStops   []named `json:"cap_stops"`
		PlacedAt   []named `json:"placed_at"`
		Outcomes   []named `json:"link_outcomes"`
		Reports    []named `json:"reports"`
		Intake     []named `json:"intake"`
		Dates      []named `json:"dates"`
		Floors     []named `json:"floors"`
		Codes      []named `json:"codes"`
		Meet       []named `json:"meet"`
		Differ     []named `json:"differ"`
		NoCode     []named `json:"no_code"`
		Orders     []named `json:"orders"`
		Decisions  []named `json:"decisions"`
		Runs       []named `json:"runs"`
		// Kit v0.13.0's.
		Bodies []named `json:"bodies"`
		// Kit v0.15.0's.
		Tickets    []named `json:"tickets"`
		Redeems    []named `json:"redeems"`
		Statements []named `json:"statements"`
		Acts       []named `json:"acts"`
		Calls      []named `json:"calls"`
		Reads      []named `json:"reads"`
		Endings    []named `json:"outcomes"`
		Words      []named `json:"words"`
		// Kit v0.16.0's.
		Pauses  []named `json:"mailie_mcp_pauses"`
		Classes []struct {
			Code       string `json:"code"`
			Tightening bool   `json:"tightening"`
			Class      string `json:"class"`
		} `json:"classes"`
		Clean []struct {
			Raw   string `json:"raw"`
			Clean string `json:"clean"`
		} `json:"clean"`
		Hints []struct {
			Hint  string `json:"hint"`
			Valid bool   `json:"valid"`
		} `json:"hints"`
	}
	want := []struct {
		name, kind, commit string
		ascii              bool
		sha256             string
		counts             string
	}{
		{"signatures.json", "signatures", "a78bf16", true, "4ae124ea7560bcdc07dc430d5a3e6d2b16f826fd073770c1c28ca5614abb4128",
			"requests 4, answers 3, answer_checks 10 (ok 2, answer_nonce 1, hmac_bad 5, hmac_stale 1, hmac_missing 1), secrets 7 (2 valid)"},
		{"wire.json", "wire", "a78bf16", false, "71b26142b83441799eff34b2ee7d0d4d65e3c659c2f92bea65f60eedba55cd99",
			"documents 13 (5 valid), snapshots 9 (4 valid), events 17 (8 valid)"},
		{"labels.json", "labels", "a78bf16", false, "ab82c6b835cf7c02a4ab9febadc285787311f4b39d8873050b6c754f04029988",
			"clean 34, hints 14 (3 valid)"},
		// Added once wire.json was frozen: snapshots whose items share an id.
		{"wire-item-ids.json", "wire", "ee45e3a", true, "f932691c571b7b595bbde70bb3f01d31d2476c566b72f31db0581420fbcfb5ad",
			"snapshots 3 (1 valid)"},
		// Kit v0.9.0's, from the platform's design at 509cc65: the token
		// part, an item's ordinal and tokens, and an event's stop.
		{"tokens.json", "tokens", "kit v0.9.0", false, "3a1532f466fe62764e730c179dac7fafb6c5d299bcca37628699f879ab6f4145",
			"tokens 5, refused 28 (step 1 14, step 2 3, step 3 3, step 4 3, step 5 4, step 6 1), authorization 16 (4 valid)"},
		{"reading-keys.json", "reading-keys", "kit v0.9.0", true, "e36e48edb298a7094687be177ce1bcbd51c43b2e244e03aea8ed7e62f9a4eb45",
			"reading_keys 27 (ok 5, encoding 7, not_canonical 5, low_order 5, fingerprint 5)"},
		{"wire-tokens.json", "wire-tokens", "kit v0.9.0", true, "29ce40de7595e6941df77b9f54b0ec157fe0c7c72503648662d2b6f892f795ab",
			"records 41 (12 valid), feeds 13 (7 valid), applied 50 (14 valid), usage 18 (6 valid), actions 17 (apply 2, reset 1, revoke 4, narrow 9, refuse 1)"},
		{"wire-snapshot-tokens.json", "wire", "kit v0.9.0", false, "0bbdc9afec9847e4a9ae76e5bbead2e8cce9da641ac8ee053c1114428ec16d1a",
			"snapshots 24 (9 valid)"},
		{"wire-events-stop.json", "wire", "kit v0.9.0", false, "a9e91def4a6beff52e5ffc0f3dbaaf8ef733882ba89e89d13b3a544836387156",
			"events 14 (6 valid)"},
		// Kit v0.10.0's, from the platform's design at 509cc65: the
		// settings part, its commands and their MAC.
		{"wire-settings.json", "wire-settings", "kit v0.10.0", false, "7f444907e80de3bcf961aed944462e4f02b2601d195c1319efdfc89c30da609e",
			"sections 230 (61 valid), persons 47 (8 valid)"},
		{"wire-commands.json", "wire-commands", "kit v0.10.0", false, "463aa5b17dea3848e5693d5afab13955ff6a9476b29f93b961a1f45812030aa5",
			"feeds 17 (6 valid), actions 14 (run 7, reset 1, expired 2, invalid_command 4), commands 161 (75 valid), results 64 (24 valid), batches 11 (3 valid), classes 76 (retry 13, final 63)"},
		{"command-macs.json", "command-macs", "kit v0.10.0", true, "afa17bc71efe45f8e80330d0622b7e237fc8f1d2183a75969a1195186596c42c",
			"macs 21 (7 valid)"},
		// Kit v0.11.0's, from the platform's spec 14.13 at 958c3b4 and its
		// log of week 45 to 47: the relink and its pairing route, and what
		// rides its release.
		{"wire-pairing.json", "wire-pairing", "kit v0.11.0", true, "ab1e0348a756d55f306096ae5d6a960ebe7c1036a649ea3210f54cca442ce5da",
			"answers 7 (2 valid), commands 13 (5 valid), results 34 (20 valid), pairings 32 (9 valid), classes 6 (retry 0, final 6)"},
		{"wire-v011.json", "wire-v011", "kit v0.11.0", false, "f73724b022b5ccd3673d95708b7a642361c63f05ef9947d7357094e008e60b4c",
			"sections 20 (11 valid), commands 11 (4 valid), results 13 (5 valid), pages 6 (apply 1, reset 2, revoke 0, narrow 2, refuse 1)"},
		// Kit v0.12.0's, from the platform's spec section 15 at cfbd3eb:
		// the entitlements and usage part, and what rides its release.
		{"wire-entitlements.json", "wire-entitlements", "kit v0.12.0", true, "118708c7304e5ec0a29f63d49b020adf76ce7501438ca7d5033a21b86308a4e5",
			"documents 162 (34 valid), feeds 28 (10 valid), applied 21 (7 valid), actions 18 (apply 2, ignore 2, invalid 1, keep 1, refuse 9, reset 3), gets 10 (apply 1, fresh 1, ignore 1, none 2, not_found 1, refuse 3, reset 1), sequences 6, versions 4, links 17 (link 11, refuse_link 6), resets 2 (reset 2), freeze 17 (fire 7, hold 4, none 4, wait 2), caps 14, codes_after 6 (none 3, send 3), places 13 (keep 1, lift 9, stop 3), trial_stops 10 (keep 5, lift 5), cap_stops 6 (lift 4, stop 2), placed_at 9 (keep 3, set 6), link_outcomes 13 (commit 3, link_paused 1, undo_link 4, undo_pairing 5)"},
		{"wire-usage.json", "wire-usage", "kit v0.12.0", true, "bb8787b65f459ac59a4ea3e31aa898d37fd11fdd0799291398ffb85fa8ae5ba2",
			"answers 11 (4 valid), reports 44 (12 valid), intake 11"},
		{"usage-dates.json", "usage-dates", "kit v0.12.0", true, "d0645f87a0c44ee8c7425d47a6e3dd7d57b213ef9308d7ef60e758b0f7f89c47",
			"dates 14, floors 2"},
		{"trial-codes.json", "trial-codes", "kit v0.12.0", false, "3f5096f537cd84b655dec106ec7cd601bbba80a770746be86a5332a612670bb4",
			"codes 24, meet 10, differ 11, no_code 25"},
		{"wire-link-check.json", "wire-link-check", "kit v0.12.0", true, "6c8c6799bd15aa318ef404466299d20bef15132df2f87d146d6ef001e63b6655",
			"requests 23 (7 valid), answers 20 (7 valid)"},
		{"wire-events-codes.json", "wire-events-codes", "kit v0.12.0", false, "2a5368ee2729ffdd6099ce86fc5f148358bff2a535c96925f1ec34dc5bbff9c8",
			"events 38 (9 valid)"},
		{"wire-trim.json", "wire-trim", "kit v0.12.0", true, "638b67f840fb2840dce2b5cc5c0ad23581998607029cc7fd7e9aeb5ceab3296b",
			"answers 15 (7 valid), results 38 (14 valid), orders 40 (13 valid), decisions 47 (refused 21, resend 3, run 13, wait 10), runs 16"},
		{"trim-macs.json", "trim-macs", "kit v0.12.0", true, "d9f7f4221cd06aa1dd7bb4e305201c9c62a0f6998adf0d2b841dd18ce2e776ab",
			"macs 22 (8 valid)"},
		{"wire-v012.json", "wire-v012", "kit v0.12.0", false, "2c0be71eff8f1deef3ebe2bc7ab6c2fc9a15bdf066dcf53bdabf062d85787d60",
			"snapshots 15 (6 valid), sections 15 (5 valid), results 8 (4 valid)"},
		// Kit v0.13.0's, from the platform's build plan of the address book
		// (section 2) at 42a1de4a.
		{"wire-address-book.json", "wire-address-book", "kit v0.13.0", true, "eca2ae95c3393518fd687b5482579129d4b6fcdba90da8d9b6d6ae91edafedb7",
			"answers 31 (11 valid), documents 18 (9 valid), bodies 44 (12 valid)"},
		// and Wappie's notice that rides its release.
		{"wire-v013.json", "wire-v013", "kit v0.13.0", false, "b4e35692fc59db748970ab5655462901c15196ed5b3d64d95257100b95bc3317",
			"persons 24 (6 valid)"},
		// Kit v0.14.0's, from the platform's spec, sections
		// 16.2, 16.4 and 16.6, at 190185b3:
		// the account document's address_book judged apart.
		{"wire-v014.json", "wire-v014", "kit v0.14.0", true, "bb4365e85336dec499c67c876168b5ac1c995b1df88ac7cfd5fcce0d7534ed2b",
			"documents 33 (29 valid), feeds 5 (3 valid)"},
		// Kit v0.15.0's, from the platform's design of a ticketed act
		// (everything-in-the-console.md, section 5) at 1d335636.
		{"tickets.json", "tickets", "kit v0.15.0", false, "6a7ac27726d611a720c5d3b85ccc55cb0355ea041117ca4a2ec6a628ed2e56d5",
			"refused 22, tickets 4"},
		{"wire-tickets.json", "wire-tickets", "kit v0.15.0", true, "9670f5c67e7f92cc50f40ed39ffbcb13c17a1d46d31029a4331e978700f6c9c6",
			"answers 33 (10 valid), redeems 37 (8 valid)"},
		{"signin-statements.json", "signin-statements", "kit v0.15.0", true, "93b06464a2701bef85aba2fd788b404e2d282245240054cee1f3b0ff209941f6",
			"statements 61 (claim 30, header 7, malformed 7, ok 10, signature 6, unknown_key 1)"},
		{"wire-ticket-calls.json", "wire-ticket-calls", "kit v0.15.0", false, "050fdd9c6e68acc33d47c89599ff5fd68da0ddaa256d2998624985356ece22cc",
			"acts 6, calls 29 (6 valid), reads 8 (1 valid), outcomes 118 (43 valid), words 33"},
		{"wire-v015.json", "wire-v015", "kit v0.15.0", false, "68aefb9382277aa6431a0c606ff76ad09d9e72e8114199ec6fda55756fb576c9",
			"sections 19 (5 valid)"},
		// Kit v0.16.0's, from the platform's settled design of Mailie's mcp
		// section (mailie-mcp-section.md) at 2dea495a.
		{"wire-v016.json", "wire-v016", "kit v0.16.0", false, "587abc47264d9e9fbcf6c57489e2b9b5d006a0cf58ef200b1ae1a5025e415dc7",
			"sections 98 (28 valid), commands 23 (10 valid), results 31 (23 valid), mailie_mcp_pauses 4 (refuse 3, serve 1)"},
	}
	entries, err := fs.ReadDir(vectors.FS, "platform/contract-v1")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(want) {
		t.Errorf("platform/contract-v1 holds %d files, want %d", len(entries), len(want))
	}
	for _, w := range want {
		path := "platform/contract-v1/" + w.name
		raw, err := fs.ReadFile(vectors.FS, path)
		if err != nil {
			t.Error(err)
			continue
		}
		if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != w.sha256 {
			t.Errorf("%s is not the file captured at platform %s (PROVENANCE.md)", path, w.commit)
		}
		if ascii := !bytes.ContainsFunc(raw, func(r rune) bool { return r >= 0x80 }); ascii != w.ascii || !utf8.Valid(raw) {
			t.Errorf("%s: ASCII only is %v, want %v, or not UTF-8", path, ascii, w.ascii)
		}
		if !bytes.HasSuffix(raw, []byte("}\n")) || bytes.HasSuffix(raw, []byte("\n\n")) {
			t.Errorf("%s does not end with exactly one newline", path)
		}
		var f file
		dec := json.NewDecoder(bytes.NewReader(raw))
		if err := dec.Decode(&f); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if f.Format != "thehappie-contract/vectors" || f.Version != 1 || f.Kind != w.kind {
			t.Errorf("%s: header %q %d %q", path, f.Format, f.Version, f.Kind)
		}
		var counts []string
		list := func(name string, cases []named) {
			if len(cases) == 0 {
				return
			}
			names, valid, results := map[string]bool{}, 0, map[string]int{}
			for _, c := range cases {
				if c.Name == "" || names[c.Name] {
					t.Errorf("%s: an empty or repeated %s case %q", path, name, c.Name)
				}
				names[c.Name] = true
				if c.Valid != nil && *c.Valid {
					valid++
				}
				results[c.Result]++
			}
			actions := map[string]int{}
			for _, c := range cases {
				if c.Action != "" {
					actions[c.Action]++
				}
			}
			switch {
			case strings.HasPrefix(w.commit, "kit v0.12") && len(actions) > 0:
				// Kit v0.12.0's lists: each action's count, by name.
				var parts []string
				for _, a := range slices.Sorted(maps.Keys(actions)) {
					parts = append(parts, fmt.Sprintf("%s %d", a, actions[a]))
				}
				counts = append(counts, fmt.Sprintf("%s %d (%s)", name, len(cases), strings.Join(parts, ", ")))
			case name == "statements":
				var parts []string
				for _, r := range slices.Sorted(maps.Keys(results)) {
					parts = append(parts, fmt.Sprintf("%s %d", r, results[r]))
				}
				counts = append(counts, fmt.Sprintf("%s %d (%s)", name, len(cases), strings.Join(parts, ", ")))
			case name == "mailie_mcp_pauses":
				answers := map[string]int{}
				for _, c := range cases {
					answers[c.Answer]++
				}
				counts = append(counts, fmt.Sprintf("%s %d (refuse %d, serve %d)", name, len(cases), answers["refuse"], answers["serve"]))
			case name == "refused" && w.kind == "tickets":
				counts = append(counts, fmt.Sprintf("%s %d", name, len(cases)))
			case name == "reading_keys":
				counts = append(counts, fmt.Sprintf("%s %d (ok %d, encoding %d, not_canonical %d, low_order %d, fingerprint %d)", name, len(cases),
					results["ok"], results["encoding"], results["not_canonical"], results["low_order"], results["fingerprint"]))
			case name == "refused":
				steps := map[int]int{}
				for _, c := range cases {
					steps[c.Step]++
				}
				counts = append(counts, fmt.Sprintf("%s %d (step 1 %d, step 2 %d, step 3 %d, step 4 %d, step 5 %d, step 6 %d)", name, len(cases),
					steps[1], steps[2], steps[3], steps[4], steps[5], steps[6]))
			case name == "actions" && w.kind == "wire-commands":
				actions := map[string]int{}
				for _, c := range cases {
					actions[c.Action]++
				}
				counts = append(counts, fmt.Sprintf("%s %d (run %d, reset %d, expired %d, invalid_command %d)", name, len(cases),
					actions["run"], actions["reset"], actions["expired"], actions["invalid_command"]))
			case name == "actions" || name == "pages":
				actions := map[string]int{}
				for _, c := range cases {
					actions[c.Action]++
				}
				counts = append(counts, fmt.Sprintf("%s %d (apply %d, reset %d, revoke %d, narrow %d, refuse %d)", name, len(cases),
					actions["apply"], actions["reset"], actions["revoke"], actions["narrow"], actions["refuse"]))
			case cases[0].Result != "":
				counts = append(counts, fmt.Sprintf("%s %d (ok %d, answer_nonce %d, hmac_bad %d, hmac_stale %d, hmac_missing %d)", name, len(cases),
					results["ok"], results["answer_nonce"], results["hmac_bad"], results["hmac_stale"], results["hmac_missing"]))
			case cases[0].Valid != nil:
				counts = append(counts, fmt.Sprintf("%s %d (%d valid)", name, len(cases), valid))
			default:
				counts = append(counts, fmt.Sprintf("%s %d", name, len(cases)))
			}
		}
		list("requests", f.Requests)
		list("answers", f.Answers)
		list("answer_checks", f.Checks)
		list("secrets", f.Secrets)
		list("documents", f.Documents)
		list("snapshots", f.Snapshots)
		list("events", f.Events)
		list("tokens", f.Tokens)
		list("refused", f.Refused)
		list("authorization", f.Headers)
		list("reading_keys", f.Keys)
		list("records", f.Records)
		list("feeds", f.Feeds)
		list("applied", f.Applied)
		list("usage", f.Usage)
		list("actions", f.Actions)
		list("sections", f.Sections)
		list("persons", f.Persons)
		list("commands", f.Commands)
		list("results", f.Results)
		list("batches", f.Batches)
		list("macs", f.MACs)
		list("pairings", f.Pairings)
		list("pages", f.Pages)
		for _, l := range []struct {
			name  string
			cases []named
		}{
			{"gets", f.Gets}, {"sequences", f.Sequences}, {"versions", f.Versions}, {"links", f.Links}, {"resets", f.Resets},
			{"freeze", f.Freeze}, {"caps", f.Caps}, {"codes_after", f.CodesAfter}, {"places", f.Places}, {"trial_stops", f.TrialStops},
			{"cap_stops", f.CapStops}, {"placed_at", f.PlacedAt}, {"link_outcomes", f.Outcomes}, {"reports", f.Reports}, {"intake", f.Intake}, {"dates", f.Dates}, {"floors", f.Floors},
			{"codes", f.Codes}, {"meet", f.Meet}, {"differ", f.Differ}, {"no_code", f.NoCode}, {"orders", f.Orders},
			{"decisions", f.Decisions}, {"runs", f.Runs}, {"bodies", f.Bodies},
			{"tickets", f.Tickets}, {"redeems", f.Redeems}, {"statements", f.Statements}, {"acts", f.Acts}, {"calls", f.Calls}, {"reads", f.Reads},
			{"outcomes", f.Endings}, {"words", f.Words}, {"mailie_mcp_pauses", f.Pauses},
		} {
			list(l.name, l.cases)
		}
		if len(f.Classes) > 0 {
			classes := map[string]int{}
			for _, c := range f.Classes {
				classes[c.Class]++
			}
			counts = append(counts, fmt.Sprintf("classes %d (retry %d, final %d)", len(f.Classes), classes["retry"], classes["final"]))
		}
		if len(f.Clean) > 0 {
			raws := map[string]bool{}
			for _, c := range f.Clean {
				if raws[c.Raw] {
					t.Errorf("%s: a repeated raw label", path)
				}
				raws[c.Raw] = true
			}
			valid := 0
			for _, h := range f.Hints {
				if h.Valid {
					valid++
				}
			}
			counts = append(counts, fmt.Sprintf("clean %d, hints %d (%d valid)", len(f.Clean), len(f.Hints), valid))
		}
		if got := strings.Join(counts, ", "); got != w.counts {
			t.Errorf("%s: %s; want %s", path, got, w.counts)
		}
	}
}
