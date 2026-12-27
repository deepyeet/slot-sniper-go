// Package archtest mechanically enforces the import DAG and the
// non-evasive safety-enum switch rule (PLAN.md Rev 7, T0.4;
// R3-11, R3-12, R4-10, R5-9). It is test-only: production imports
// are inspected via `go list` .Imports, explicitly excluding
// TestImports/XTestImports so integration tests compile freely.
// The import check unions every plan build context (see
// planBuildContexts) so GOOS/GOARCH/tag-gated files cannot evade
// the allowlist (review-m0m14 M1).
package archtest

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// allowedInternalImports is the exact literal production-import
// allowlist from PLAN.md Rev 7 T0.4. Any slot-sniper/... production
// import not listed here fails, as does any package not listed
// here (adding a package requires updating PLAN.md and this table).
//
// One addition to the PLAN table: slot-sniper/internal/archtest
// itself. `go list ./internal/...` lists this test-only package
// with no production imports, so omitting it would make the literal
// table fail on itself. It is allowed no internal imports.
var allowedInternalImports = map[string][]string{
	"slot-sniper/cmd/slot-sniper":             {"slot-sniper/internal/cli"},
	"slot-sniper/internal/domain":             {}, // stdlib ONLY
	"slot-sniper/internal/obs":                {"slot-sniper/internal/domain"},
	"slot-sniper/internal/config":             {"slot-sniper/internal/domain"},
	"slot-sniper/internal/policy":             {"slot-sniper/internal/domain"},
	"slot-sniper/internal/state":              {"slot-sniper/internal/domain"},
	"slot-sniper/internal/state/storeclient":  {"slot-sniper/internal/domain", "slot-sniper/internal/state", "slot-sniper/internal/store"},
	"slot-sniper/internal/state/rpcclient":    {"slot-sniper/internal/domain", "slot-sniper/internal/state", "slot-sniper/internal/rpc", "slot-sniper/internal/execjournal", "slot-sniper/internal/obs"},
	"slot-sniper/internal/execjournal":        {"slot-sniper/internal/domain", "slot-sniper/internal/state", "slot-sniper/internal/obs"},
	"slot-sniper/internal/store":              {"slot-sniper/internal/domain", "slot-sniper/internal/obs", "slot-sniper/internal/policy", "slot-sniper/internal/state"},
	"slot-sniper/internal/transport":          {}, // stdlib ONLY
	"slot-sniper/internal/transport/loopback": {"slot-sniper/internal/transport", "slot-sniper/internal/obs"},
	"slot-sniper/internal/transport/tsnet":    {"slot-sniper/internal/transport", "slot-sniper/internal/obs"},
	"slot-sniper/internal/authz":              {"slot-sniper/internal/domain", "slot-sniper/internal/config", "slot-sniper/internal/transport"},
	"slot-sniper/internal/rpc":                {"slot-sniper/internal/domain", "slot-sniper/internal/state", "slot-sniper/internal/authz", "slot-sniper/internal/transport", "slot-sniper/internal/obs"},
	"slot-sniper/internal/notify":             {"slot-sniper/internal/domain", "slot-sniper/internal/state", "slot-sniper/internal/obs"},
	"slot-sniper/internal/watchdog":           {"slot-sniper/internal/domain", "slot-sniper/internal/store", "slot-sniper/internal/notify", "slot-sniper/internal/obs"},
	"slot-sniper/internal/coord":              {"slot-sniper/internal/domain", "slot-sniper/internal/config", "slot-sniper/internal/store", "slot-sniper/internal/policy", "slot-sniper/internal/authz", "slot-sniper/internal/state", "slot-sniper/internal/transport", "slot-sniper/internal/rpc", "slot-sniper/internal/notify", "slot-sniper/internal/watchdog", "slot-sniper/internal/obs"},
	"slot-sniper/internal/agent":              {"slot-sniper/internal/domain", "slot-sniper/internal/state", "slot-sniper/internal/obs"},
	"slot-sniper/internal/flow":               {"slot-sniper/internal/domain", "slot-sniper/internal/obs"},
	"slot-sniper/internal/engine":             {"slot-sniper/internal/domain", "slot-sniper/internal/policy", "slot-sniper/internal/state", "slot-sniper/internal/agent", "slot-sniper/internal/obs", "slot-sniper/internal/flow"},
	"slot-sniper/internal/driver":             {"slot-sniper/internal/domain", "slot-sniper/internal/obs"},
	"slot-sniper/internal/driver/cdp":         {"slot-sniper/internal/driver", "slot-sniper/internal/domain", "slot-sniper/internal/obs"},
	"slot-sniper/internal/provider":           {"slot-sniper/internal/domain", "slot-sniper/internal/driver", "slot-sniper/internal/obs", "slot-sniper/internal/flow"},
	"slot-sniper/internal/provider/weversejp": {"slot-sniper/internal/provider", "slot-sniper/internal/domain", "slot-sniper/internal/driver"},
	"slot-sniper/internal/provider/weverseshop": {
		"slot-sniper/internal/provider", "slot-sniper/internal/domain", "slot-sniper/internal/driver"},
	"slot-sniper/internal/provider/examplecafe": {
		"slot-sniper/internal/provider", "slot-sniper/internal/domain", "slot-sniper/internal/driver", "slot-sniper/internal/flow"},
	"slot-sniper/internal/planner":            {"slot-sniper/internal/domain", "slot-sniper/internal/state"},
	"slot-sniper/internal/execnode":           {"slot-sniper/internal/config", "slot-sniper/internal/planner", "slot-sniper/internal/domain", "slot-sniper/internal/policy", "slot-sniper/internal/rpc", "slot-sniper/internal/state", "slot-sniper/internal/state/rpcclient", "slot-sniper/internal/execjournal", "slot-sniper/internal/engine", "slot-sniper/internal/agent", "slot-sniper/internal/driver", "slot-sniper/internal/driver/cdp", "slot-sniper/internal/provider", "slot-sniper/internal/provider/weversejp", "slot-sniper/internal/provider/weverseshop", "slot-sniper/internal/provider/examplecafe", "slot-sniper/internal/obs"},
	"slot-sniper/internal/cli":                {"slot-sniper/internal/domain", "slot-sniper/internal/store", "slot-sniper/internal/authz", "slot-sniper/internal/coord", "slot-sniper/internal/execnode", "slot-sniper/internal/rpc", "slot-sniper/internal/config", "slot-sniper/internal/transport", "slot-sniper/internal/transport/loopback", "slot-sniper/internal/transport/tsnet", "slot-sniper/internal/obs"},
	"slot-sniper/internal/archtest":           {}, // test-only; see table comment
	"slot-sniper/internal/e2e":                {}, // test-only (T5.4 suite); doc.go has no imports
	"slot-sniper/internal/testutil/faketsnet": {"slot-sniper/internal/transport"},
	"slot-sniper/internal/testutil/fakesite":  {"slot-sniper/internal/domain"},
}

// safetyEnumTypes are the enums PLAN.md §1.2 rule 6 requires
// exhaustive-or-fail-closed switches over.
var safetyEnumTypes = []string{
	"FailureKind", "GateKind", "RunStatus", "RunKind",
	"Tier", "PolicyMode", "AgentOutcome", "ObserveVerdict",
	// Gates/flows G1 (§2.2): all five gate enums are safety enums.
	"GateType", "GateEpisodeStatus", "GateOutcome",
	"ResponderClass", "AnswerFloor",
	// Gates/flows G4a (§4.2): flow enums are safety enums.
	"StateKind", "StateVerificationLevel",
}

// permissiveConsts are values a default: branch must never
// assign/return: they mean "proceed / success / no gate", so
// routing an unrecognized safety value to them is exactly the
// evasion R3-12 exists to catch. (Bool/int default polarity is
// not AST-decidable — e.g. RequiresHuman's default returns true,
// IsTerminalForRetention's returns false, both fail-closed — so
// those are required only to decide something, never to be empty
// or no-op; polarity remains a review concern. A nil literal in a
// default return/assignment IS AST-decidable and is rejected
// outright, including in multi-value returns: PLAN §1.2 rule 6
// requires a non-nil error or fail-closed sentinel, so even
// `return nil, errFailClosed` must be restructured — review-m0m14
// M2.)
var permissiveConsts = map[string]bool{
	"FailureNone":            true,
	"GateNone":               true,
	"StatusBooked":           true,
	"StatusVerifiedClear":    true,
	"RunKindBook":            true,
	"RunKindChange":          true,
	"TierDeterministic":      true,
	"PolicyModeAuto":         true,
	"AgentOutcomeActionDone": true,
	"ObserveOpenReservable":  true,
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("archtest: cannot locate own source file")
	}
	// internal/archtest/arch_test.go -> module root is ../..
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func TestArchImportAllowlistAndNonEvasiveSwitches(t *testing.T) {
	root := moduleRoot(t)
	checkImportAllowlist(t, root)
	checkSafetySwitches(t, root)
}

// buildContext is one GOOS/GOARCH/tags combination `go list` is
// run under. A single host-context listing only reports files
// selected by that context, so imports in //go:build windows,
// _amd64.go, or //go:build live_tsnet files would evade the
// allowlist entirely (review-m0m14 M1: session_windows.go already
// exists, windows/amd64 is a target, and the only legitimate
// tailscale.com imports live behind live_tsnet).
type buildContext struct {
	goos, goarch, tags string
}

func (c buildContext) label() string {
	if c.tags == "" {
		return c.goos + "/" + c.goarch
	}
	return c.goos + "/" + c.goarch + " -tags " + c.tags
}

// planBuildContexts is every build context PLAN.md targets:
// GOOS/GOARCH in {linux/arm64, linux/amd64, windows/amd64} crossed
// with tags in {none, live_tsnet}. The import check unions all of
// them before applying the allowlist. A context whose listing
// fails (e.g. live_tsnet before its dependency lands in go.mod)
// fails the test closed, which is the right direction.
var planBuildContexts = []buildContext{
	{"linux", "arm64", ""},
	{"linux", "arm64", "live_tsnet"},
	{"linux", "amd64", ""},
	{"linux", "amd64", "live_tsnet"},
	{"windows", "amd64", ""},
	{"windows", "amd64", "live_tsnet"},
}

func checkImportAllowlist(t *testing.T, root string) {
	t.Helper()
	union, err := collectImports(root)
	if err != nil {
		t.Fatalf("archtest: %v", err)
	}
	for _, msg := range checkCollectedImports(union) {
		t.Error(msg)
	}
}

// collectImports runs `go list` under every plan build context
// and unions the results: package -> import -> contexts it was
// seen in (for diagnostics). Packages with no imports in any
// context still appear, with an empty import map.
func collectImports(root string) (map[string]map[string][]string, error) {
	// PLAN.md specifies `go list ... ./cmd/... ./internal/...`.
	// Before cmd/ exists that pattern hard-fails ("lstat ./cmd/"),
	// so include each root only once it exists; the allowlist
	// table itself is unchanged and complete for the final tree.
	var patterns []string
	for _, dir := range []string{"cmd", "internal"} {
		if st, err := os.Stat(filepath.Join(root, dir)); err == nil && st.IsDir() {
			patterns = append(patterns, "./"+dir+"/...")
		}
	}
	if len(patterns) == 0 {
		return nil, fmt.Errorf("neither cmd/ nor internal/ exists under module root %s", root)
	}

	// Strip inherited build-context variables so the "none" tag
	// context cannot silently inherit a caller's GOFLAGS=-tags,
	// and GOOS/GOARCH are exactly the context under test.
	baseEnv := []string{}
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		switch name {
		case "GOOS", "GOARCH", "GOFLAGS", "GOTOOLCHAIN":
			continue
		}
		baseEnv = append(baseEnv, kv)
	}

	union := map[string]map[string][]string{}
	for _, ctx := range planBuildContexts {
		args := []string{"list"}
		if ctx.tags != "" {
			args = append(args, "-tags", ctx.tags)
		}
		args = append(args, "-f", "{{.ImportPath}} {{.Imports}}")
		args = append(args, patterns...)
		cmd := exec.Command("go", args...)
		cmd.Dir = root
		cmd.Env = append(append([]string{}, baseEnv...),
			"GOOS="+ctx.goos, "GOARCH="+ctx.goarch,
			"GOFLAGS=", "GOTOOLCHAIN=local")
		out, err := cmd.Output()
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				return nil, fmt.Errorf("go list %v (%s) failed: %v\n%s", patterns, ctx.label(), err, ee.Stderr)
			}
			return nil, fmt.Errorf("go list %v (%s) failed: %v", patterns, ctx.label(), err)
		}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if line == "" {
				continue
			}
			fields := strings.Fields(line)
			pkg := fields[0]
			if union[pkg] == nil {
				union[pkg] = map[string][]string{}
			}
			for _, imp := range fields[1:] {
				imp = strings.Trim(imp, "[]")
				if imp == "" {
					continue
				}
				union[pkg][imp] = append(union[pkg][imp], ctx.label())
			}
		}
	}
	return union, nil
}

// checkCollectedImports applies the allowlist and external-
// isolation rules to the cross-context union from collectImports.
func checkCollectedImports(union map[string]map[string][]string) []string {
	var problems []string
	pkgs := make([]string, 0, len(union))
	for pkg := range union {
		pkgs = append(pkgs, pkg)
	}
	sort.Strings(pkgs)
	for _, pkg := range pkgs {
		allowed, known := allowedInternalImports[pkg]
		if !known {
			problems = append(problems, fmt.Sprintf("archtest: package %s is not in the PLAN.md T0.4 allowlist table; update PLAN.md and allowedInternalImports together", pkg))
			continue
		}
		allowedSet := map[string]bool{}
		for _, a := range allowed {
			allowedSet[a] = true
		}
		imps := make([]string, 0, len(union[pkg]))
		for imp := range union[pkg] {
			imps = append(imps, imp)
		}
		sort.Strings(imps)
		for _, imp := range imps {
			seenIn := strings.Join(union[pkg][imp], ", ")
			switch {
			case strings.HasPrefix(imp, "slot-sniper/"):
				if !allowedSet[imp] {
					problems = append(problems, fmt.Sprintf("archtest: %s imports %s (seen in %s), not in its PLAN.md T0.4 allowlist %v", pkg, imp, seenIn, allowed))
				}
			case imp == "database/sql" || imp == "modernc.org/sqlite" || strings.HasPrefix(imp, "modernc.org/sqlite/"):
				if pkg != "slot-sniper/internal/store" {
					problems = append(problems, fmt.Sprintf("archtest: %s imports %s (seen in %s); database/sql and modernc.org/sqlite are store-only (PLAN.md §1.2 rule 3)", pkg, imp, seenIn))
				}
			case imp == "tailscale.com" || strings.HasPrefix(imp, "tailscale.com/"):
				if pkg != "slot-sniper/internal/transport/tsnet" {
					problems = append(problems, fmt.Sprintf("archtest: %s imports %s (seen in %s); tailscale.com is transport/tsnet-only (PLAN.md §1.2 rule 4)", pkg, imp, seenIn))
				}
			}
			if pkg == "slot-sniper/internal/domain" && strings.Contains(strings.SplitN(imp, "/", 2)[0], ".") {
				problems = append(problems, fmt.Sprintf("archtest: internal/domain imports non-stdlib %s (seen in %s); domain is stdlib-only (PLAN.md §1.2 rule 2)", imp, seenIn))
			}
		}
	}
	if _, ok := union["slot-sniper/internal/domain"]; !ok {
		problems = append(problems, "archtest: go list did not report slot-sniper/internal/domain in any build context; refusing to pass vacuously")
	}
	return problems
}

// TestImportAllowlistCatchesContextOnlyImports is the M1
// regression case: a forbidden import that exists only in a
// windows-gated file, and another only in a live_tsnet-gated
// file, must both be caught even though neither is visible to a
// host-context (linux, no tags) listing. It runs the real
// collectImports+checkCollectedImports against a synthetic module
// in a temp dir (named slot-sniper so the real allowlist applies),
// plus a clean control module that must produce no problems.
func TestImportAllowlistCatchesContextOnlyImports(t *testing.T) {
	writeModule := func(t *testing.T, gated bool) string {
		t.Helper()
		root := t.TempDir()
		files := map[string]string{
			"go.mod":                    "module slot-sniper\n\ngo 1.24\n",
			"internal/domain/domain.go": "package domain\n",
			"internal/store/store.go":   "package store\n\nimport _ \"slot-sniper/internal/domain\"\n",
			"internal/policy/policy.go": "package policy\n\nimport _ \"slot-sniper/internal/domain\"\n",
		}
		if gated {
			// database/sql is store-only; visible only on windows.
			files["internal/policy/policy_windows.go"] = "//go:build windows\n\npackage policy\n\nimport _ \"database/sql\"\n"
			// internal/store is not in policy's allowlist; visible
			// only under -tags live_tsnet.
			files["internal/policy/policy_live.go"] = "//go:build live_tsnet\n\npackage policy\n\nimport _ \"slot-sniper/internal/store\"\n"
		}
		for rel, content := range files {
			path := filepath.Join(root, rel)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return root
	}

	union, err := collectImports(writeModule(t, true))
	if err != nil {
		t.Fatalf("collectImports(gated fixture): %v", err)
	}
	problems := checkCollectedImports(union)
	joined := strings.Join(problems, "\n")
	if !strings.Contains(joined, "database/sql") || !strings.Contains(joined, "windows/amd64") {
		t.Errorf("windows-only forbidden import not caught; problems:\n%s", joined)
	}
	if !strings.Contains(joined, "slot-sniper/internal/store") || !strings.Contains(joined, "live_tsnet") {
		t.Errorf("live_tsnet-only forbidden import not caught; problems:\n%s", joined)
	}
	// Neither gated import may be attributed to a linux no-tags
	// context: that would mean the fixture is not actually gated
	// and the test proves nothing about context unioning.
	for _, p := range problems {
		if strings.Contains(p, "database/sql") && strings.Contains(p, "linux/") {
			t.Errorf("windows-only import attributed to a linux context: %s", p)
		}
	}

	cleanUnion, err := collectImports(writeModule(t, false))
	if err != nil {
		t.Fatalf("collectImports(clean fixture): %v", err)
	}
	if problems := checkCollectedImports(cleanUnion); len(problems) > 0 {
		t.Errorf("clean fixture produced problems: %v", problems)
	}
}

// enumConsts maps safety-enum constant name -> type name, and
// type name -> full canonical constant set, parsed from
// internal/domain/enums.go so the checker cannot drift from the
// domain vocabulary. Aliases (RunStatusExpired = StatusExpired)
// canonicalize to their target.
type enumConsts struct {
	constType map[string]string // canonical const name -> type
	alias     map[string]string // alias name -> canonical const name
	byType    map[string]map[string]bool
}

func parseEnumConsts(t *testing.T, root string) *enumConsts {
	t.Helper()
	path := filepath.Join(root, "internal", "domain", "enums.go")
	fset := token.NewFileSet()
	var files []*ast.File
	for _, rel := range []string{"internal/domain/enums.go", "internal/domain/gates.go", "internal/flow/types.go"} {
		name := rel
		f, err := parser.ParseFile(fset, filepath.Join(root, rel), nil, 0)
		if err != nil {
			t.Fatalf("archtest: parse %s: %v", name, err)
		}
		files = append(files, f)
	}
	ec := &enumConsts{
		constType: map[string]string{},
		alias:     map[string]string{},
		byType:    map[string]map[string]bool{},
	}
	safety := map[string]bool{}
	for _, name := range safetyEnumTypes {
		safety[name] = true
		ec.byType[name] = map[string]bool{}
	}
	for _, f := range files {
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, spec := range gd.Specs {
				vs := spec.(*ast.ValueSpec)
				if vs.Type != nil {
					typeIdent, ok := vs.Type.(*ast.Ident)
					if !ok || !safety[typeIdent.Name] {
						continue
					}
					for _, name := range vs.Names {
						ec.constType[name.Name] = typeIdent.Name
						ec.byType[typeIdent.Name][name.Name] = true
					}
					continue
				}
				// Untyped alias: Name = OtherConst.
				for i, name := range vs.Names {
					if i < len(vs.Values) {
						if target, ok := vs.Values[i].(*ast.Ident); ok {
							if _, known := ec.constType[target.Name]; known {
								ec.alias[name.Name] = target.Name
							}
						}
					}
				}
			}
		}
	}
	for _, name := range safetyEnumTypes {
		if len(ec.byType[name]) == 0 {
			t.Fatalf("archtest: no constants found for safety enum %s in %s; refusing to pass vacuously", name, path)
		}
	}
	return ec
}

// canonical resolves a constant name (possibly an alias) to its
// canonical name and safety type, if it is a safety-enum constant.
func (ec *enumConsts) canonical(name string) (string, string, bool) {
	if target, ok := ec.alias[name]; ok {
		name = target
	}
	typ, ok := ec.constType[name]
	return name, typ, ok
}

func checkSafetySwitches(t *testing.T, root string) {
	t.Helper()
	ec := parseEnumConsts(t, root)
	checked := 0
	for _, dir := range []string{"cmd", "internal"} {
		base := filepath.Join(root, dir)
		if _, err := os.Stat(base); err != nil {
			continue
		}
		err := filepath.WalkDir(base, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return fmt.Errorf("parse %s: %w", path, err)
			}
			isDomain := filepath.Dir(path) == filepath.Join(root, "internal", "domain")
			for _, msg := range checkFileSwitches(fset, f, ec, isDomain) {
				t.Error(msg)
			}
			checked++
			return nil
		})
		if err != nil {
			t.Fatalf("archtest: walk %s: %v", base, err)
		}
	}
	if checked == 0 {
		t.Fatal("archtest: no production Go files checked for safety switches; refusing to pass vacuously")
	}
}

// checkFileSwitches returns one message per non-evasive-switch
// violation in f. isDomain marks files inside internal/domain,
// where safety constants are unqualified.
func checkFileSwitches(fset *token.FileSet, f *ast.File, ec *enumConsts, isDomain bool) []string {
	domainAlias := ""
	dotImport := false
	for _, imp := range f.Imports {
		if strings.Trim(imp.Path.Value, `"`) != "slot-sniper/internal/domain" {
			continue
		}
		switch {
		case imp.Name == nil:
			domainAlias = "domain"
		case imp.Name.Name == ".":
			dotImport = true
		case imp.Name.Name == "_":
		default:
			domainAlias = imp.Name.Name
		}
	}
	resolve := func(expr ast.Expr) (string, string, bool) {
		switch e := expr.(type) {
		case *ast.Ident:
			if isDomain || dotImport {
				return ec.canonical(e.Name)
			}
		case *ast.SelectorExpr:
			if x, ok := e.X.(*ast.Ident); ok && domainAlias != "" && x.Name == domainAlias {
				return ec.canonical(e.Sel.Name)
			}
		}
		return "", "", false
	}

	var problems []string
	ast.Inspect(f, func(n ast.Node) bool {
		sw, ok := n.(*ast.SwitchStmt)
		if !ok {
			return true
		}
		pos := fset.Position(sw.Pos())
		tagless := sw.Tag == nil
		if id, ok := sw.Tag.(*ast.Ident); ok && id.Name == "true" {
			tagless = true
		}

		caseConsts := map[string]bool{}
		types := map[string]bool{}
		hasNonConstCase := false
		var defaultBody []ast.Stmt
		hasDefault := false
		for _, stmt := range sw.Body.List {
			cc := stmt.(*ast.CaseClause)
			if cc.List == nil {
				hasDefault = true
				defaultBody = cc.Body
				continue
			}
			for _, expr := range cc.List {
				if tagless {
					// Boolean switch: a case comparing against a
					// safety constant is a switch over that enum
					// in disguise; exhaustiveness is unprovable,
					// so a fail-closed default is mandatory.
					found := false
					ast.Inspect(expr, func(m ast.Node) bool {
						be, ok := m.(*ast.BinaryExpr)
						if !ok || (be.Op != token.EQL && be.Op != token.NEQ) {
							return true
						}
						for _, side := range []ast.Expr{be.X, be.Y} {
							if name, typ, ok := resolve(side); ok {
								caseConsts[name] = true
								types[typ] = true
								found = true
							}
						}
						return true
					})
					if !found {
						hasNonConstCase = true
					}
					continue
				}
				if name, typ, ok := resolve(expr); ok {
					caseConsts[name] = true
					types[typ] = true
				} else {
					hasNonConstCase = true
				}
			}
		}
		if len(types) == 0 {
			return true // not a safety-enum switch
		}
		if len(types) > 1 {
			var names []string
			for typ := range types {
				names = append(names, typ)
			}
			sort.Strings(names)
			problems = append(problems, fmt.Sprintf("%s: switch mixes safety enum types %v", pos, names))
			return true
		}
		var enumType string
		for typ := range types {
			enumType = typ
		}

		if !hasDefault {
			if tagless || hasNonConstCase {
				problems = append(problems, fmt.Sprintf(
					"%s: switch over %s has no default and is not provably exhaustive; enumerate every constant or add a fail-closed default (R3-12)",
					pos, enumType))
				return true
			}
			var missing []string
			for name := range ec.byType[enumType] {
				if !caseConsts[name] {
					missing = append(missing, name)
				}
			}
			if len(missing) > 0 {
				sort.Strings(missing)
				problems = append(problems, fmt.Sprintf(
					"%s: switch over %s is not exhaustive and has no default; missing %v (R3-12)",
					pos, enumType, missing))
			}
			return true
		}

		// Default present: it must decide something fail-closed.
		// Empty and break/fallthrough-only defaults are the evasion
		// R3-12 names; a default that only logs and falls through
		// to whatever follows the switch decides nothing here.
		decides := false
		for _, stmt := range defaultBody {
			switch stmt.(type) {
			case *ast.ReturnStmt, *ast.AssignStmt, *ast.IncDecStmt:
				decides = true
			case *ast.ExprStmt:
				// panic(...) decides; other calls do not.
				if call, ok := stmt.(*ast.ExprStmt).X.(*ast.CallExpr); ok {
					if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "panic" {
						decides = true
					}
				}
			}
		}
		if !decides {
			problems = append(problems, fmt.Sprintf(
				"%s: switch over %s has an empty/no-op default; default must return/assign a fail-closed value or panic (R3-12)",
				pos, enumType))
			return true
		}
		for _, stmt := range defaultBody {
			ast.Inspect(stmt, func(m ast.Node) bool {
				var expr ast.Expr
				switch e := m.(type) {
				case *ast.Ident:
					expr = e
				case *ast.SelectorExpr:
					expr = e
				default:
					return true
				}
				if name, _, ok := resolve(expr); ok && permissiveConsts[name] {
					problems = append(problems, fmt.Sprintf(
						"%s: switch over %s default routes unrecognized values to permissive %s; default must fail closed (R3-12)",
						pos, enumType, name))
				}
				return true
			})
		}
		// A nil literal returned/assigned from default is the
		// decidable slice of permissive polarity (review-m0m14
		// M2): `default: return nil` routes an unrecognized
		// safety value to "no error, proceed". Reject nil in any
		// default return value (including multi-value returns),
		// assignment RHS, or var initializer, at any nesting
		// depth inside the default branch.
		for _, stmt := range defaultBody {
			ast.Inspect(stmt, func(m ast.Node) bool {
				var verb string
				var exprs []ast.Expr
				switch e := m.(type) {
				case *ast.ReturnStmt:
					verb, exprs = "returns", e.Results
				case *ast.AssignStmt:
					verb, exprs = "assigns", e.Rhs
				case *ast.DeclStmt:
					if gd, ok := e.Decl.(*ast.GenDecl); ok && gd.Tok == token.VAR {
						verb = "assigns"
						for _, spec := range gd.Specs {
							exprs = append(exprs, spec.(*ast.ValueSpec).Values...)
						}
					}
				default:
					return true
				}
				for _, expr := range exprs {
					if isNilLiteral(expr) {
						problems = append(problems, fmt.Sprintf(
							"%s: switch over %s default %s nil; unrecognized values must return/assign a non-nil fail-closed error or sentinel (PLAN §1.2 rule 6, R3-12)",
							pos, enumType, verb))
					}
				}
				return true
			})
		}
		return true
	})
	return problems
}

// isNilLiteral reports whether expr is a nil literal, allowing
// parentheses and the error(nil) conversion spelling.
func isNilLiteral(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return isNilLiteral(e.X)
	case *ast.Ident:
		return e.Name == "nil"
	case *ast.CallExpr:
		if id, ok := e.Fun.(*ast.Ident); ok && id.Name == "error" && len(e.Args) == 1 {
			return isNilLiteral(e.Args[0])
		}
	}
	return false
}

// TestSwitchCheckerCatchesEvasion proves the AST checker itself
// rejects the evasive shapes and accepts the legitimate ones,
// using synthetic sources (the real tree is checked above).
func TestSwitchCheckerCatchesEvasion(t *testing.T) {
	ec := parseEnumConsts(t, moduleRoot(t))
	cases := []struct {
		name string
		src  string
		bad  bool
	}{
		{"exhaustive no default", `package p
import "slot-sniper/internal/domain"
func f(k domain.GateKind) int { switch k {
case domain.GateNone, domain.GateCaptcha, domain.GateOTP, domain.GatePayment, domain.GateConsent, domain.GateAuth, domain.GateUnknown: return 1
}; return 0 }`, false},
		{"partial with sentinel default", `package p
import "slot-sniper/internal/domain"
func f(k domain.FailureKind) domain.FailureKind { switch k {
case domain.FailureNone: return k
default: return domain.FailureUnknown
} }`, false},
		{"partial with bool default", `package p
import "slot-sniper/internal/domain"
func f(k domain.FailureKind) bool { switch k {
case domain.FailureNone: return false
default: return true
} }`, false},
		{"partial no default", `package p
import "slot-sniper/internal/domain"
func f(k domain.GateKind) int { switch k {
case domain.GateCaptcha: return 1
}; return 0 }`, true},
		{"empty default", `package p
import "slot-sniper/internal/domain"
func f(k domain.GateKind) int { switch k {
case domain.GateCaptcha: return 1
default:
}; return 0 }`, true},
		{"break-only default", `package p
import "slot-sniper/internal/domain"
func f(k domain.GateKind) int { switch k {
case domain.GateCaptcha: return 1
default: break
}; return 0 }`, true},
		{"permissive default", `package p
import "slot-sniper/internal/domain"
func f(k domain.GateKind) domain.GateKind { switch k {
case domain.GateCaptcha: return k
default: return domain.GateNone
} }`, true},
		{"tagless comparison no default", `package p
import "slot-sniper/internal/domain"
func f(k domain.PolicyMode) bool { switch {
case k == domain.PolicyModeAuto: return true
}; return false }`, true},
		{"default returns nil", `package p
import "slot-sniper/internal/domain"
var errGate error
func f(k domain.GateKind) error { switch k {
case domain.GateCaptcha: return errGate
default: return nil
} }`, true},
		{"default multi-value return nil error", `package p
import "slot-sniper/internal/domain"
var errGate error
func f(k domain.GateKind) (int, error) { switch k {
case domain.GateCaptcha: return 0, errGate
default: return 1, nil
} }`, true},
		{"default multi-value return nil value", `package p
import "slot-sniper/internal/domain"
var errGate error
func f(k domain.GateKind) (any, error) { switch k {
case domain.GateCaptcha: return nil, errGate
default: return nil, errGate
} }`, true},
		{"default assigns nil", `package p
import "slot-sniper/internal/domain"
var errGate error
func f(k domain.GateKind) error { var err error; switch k {
case domain.GateCaptcha: err = errGate
default: err = nil
}; return err }`, true},
		{"default nested return parenthesized nil", `package p
import "slot-sniper/internal/domain"
var errGate error
func f(k domain.GateKind, x bool) error { switch k {
case domain.GateCaptcha: return errGate
default: if x { return (nil) }; return errGate
} }`, true},
		{"default returns non-nil error", `package p
import "slot-sniper/internal/domain"
var errGate, errUnknown error
func f(k domain.GateKind) error { switch k {
case domain.GateCaptcha: return errGate
default: return errUnknown
} }`, false},
		{"default assigns non-nil error", `package p
import "slot-sniper/internal/domain"
var errGate, errUnknown error
func f(k domain.GateKind) error { var err error; switch k {
case domain.GateCaptcha: err = errGate
default: err = errUnknown
}; return err }`, false},
		{"case returns nil, default sentinel", `package p
import "slot-sniper/internal/domain"
var errUnknown error
func f(k domain.GateKind) error { switch k {
case domain.GateNone: return nil
default: return errUnknown
} }`, false},
		{"non-safety switch ignored", `package p
func f(s string) int { switch s {
case "a": return 1
}; return 0 }`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, "synthetic.go", tc.src, 0)
			if err != nil {
				t.Fatalf("parse synthetic: %v", err)
			}
			problems := checkFileSwitches(fset, f, ec, false)
			if tc.bad && len(problems) == 0 {
				t.Errorf("expected violation, got none")
			}
			if !tc.bad && len(problems) > 0 {
				t.Errorf("expected no violation, got %v", problems)
			}
		})
	}
}
