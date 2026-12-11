// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or
// modify it under the terms of the GNU General Public License
// as published by the Free Software Foundation; version 2.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program; if not, write to the Free Software
// Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301, USA.

package scan

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/graphfrag"

	"github.com/scanoss/crypto-finder/internal/engine"
	"github.com/scanoss/crypto-finder/internal/entities"
)

// entryRuleCase is one planted crypto call in an entry_rules fixture and the
// verdict it must get. rootKind and first describe one of its chains: the
// root kind of its first frame and a substring of that frame's name. An empty
// rootKind asks for no chain check. entryRule, when set, is the catalog entry
// that chain's first frame must name.
type entryRuleCase struct {
	id, file, needle string
	reachability     string
	rootKind         callgraph.RootKind
	first            string
	entryRule        string
}

// entryRulesFixture builds testdata/entry_rules/<dir> with parser and plants
// one finding per case.
func entryRulesFixture(t *testing.T, dir, ecosystem, language string, parser callgraph.Parser, cases []entryRuleCase) entryRootsFixture {
	t.Helper()
	return entryRulesFixturePackages(t, dir, ecosystem, language, parser, cases, nil)
}

// entryRulesFixturePackages is entryRulesFixture for a fixture with packages
// in subdirectories: each packages entry maps an import path to its directory
// under the fixture, and the root is walked without them.
func entryRulesFixturePackages(t *testing.T, dir, ecosystem, language string, parser callgraph.Parser, cases []entryRuleCase, packages map[string]string) entryRootsFixture {
	t.Helper()
	_, testFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	root := filepath.Join(filepath.Dir(testFile), "testdata", "entry_rules", dir)
	dirs := make([]callgraph.PackageDir, 1, 1+len(packages))
	dirs[0] = callgraph.PackageDir{Dir: root}
	for importPath, sub := range packages {
		dirs[0].ExcludeDirs = append(dirs[0].ExcludeDirs, filepath.Join(root, sub))
		dirs = append(dirs, callgraph.PackageDir{Dir: filepath.Join(root, sub), ImportPath: importPath})
	}
	graph, err := callgraph.NewBuilderForEcosystem(ecosystem, parser).BuildFromDirectories(dirs, nil)
	if err != nil {
		t.Fatalf("BuildFromDirectories: %v", err)
	}
	report := &entities.InterimReport{Tool: entities.ToolInfo{Name: "crypto-finder", Version: "test"}}
	for _, c := range cases {
		line := lineContaining(t, filepath.Join(root, c.file), c.needle)
		report.Findings = append(report.Findings, entities.Finding{
			FilePath: c.file,
			Language: language,
			CryptographicAssets: []entities.CryptographicAsset{{
				FindingID: c.id,
				StartLine: line,
				EndLine:   line,
				Match:     c.needle,
				Rules:     []entities.RuleInfo{{ID: language + ".crypto." + c.id}},
				Metadata:  map[string]string{"assetType": "algorithm"},
			}},
		})
	}
	return entryRootsFixture{root: root, result: &engine.DepScanResult{
		Report:      report,
		CallGraph:   graph,
		Ecosystem:   ecosystem,
		ProjectRoot: root,
	}}
}

// checkEntryRules exports the fixture and checks every case.
func checkEntryRules(t *testing.T, fixture entryRootsFixture, cases []entryRuleCase) {
	t.Helper()
	graphs := exportEntryRoots(t, fixture, 0)
	for _, c := range cases {
		fg, ok := graphs[c.id]
		if !ok {
			t.Errorf("%s: no finding graph", c.id)
			continue
		}
		if fg.Reachability != c.reachability {
			t.Errorf("%s: reachability = %q, want %q (chains %+v)", c.id, fg.Reachability, c.reachability, shortChains(fg))
			continue
		}
		if c.rootKind == "" {
			continue
		}
		found := false
		for _, chain := range fg.CallChains {
			if chain[0].RootKind == string(c.rootKind) && strings.Contains(chain[0].FunctionName, c.first) &&
				(c.entryRule == "" || chain[0].EntryRule == c.entryRule) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s: chains = %+v, want one starting at %q as %s (entry rule %q)", c.id, shortChains(fg), c.first, c.rootKind, c.entryRule)
		}
	}
}

// TestExportCallGraph_JavaContainerEntryPoints: methods a Java container calls
// by reflection or lifecycle are entry points, so crypto written directly in
// them is reachable. An annotation counts through a single-type or on-demand
// import or its qualified spelling, and one of the same simple name from
// another package does not. A method nothing calls that no rule recognizes
// stays unreachable.
func TestExportCallGraph_JavaContainerEntryPoints(t *testing.T) {
	t.Parallel()
	cases := []entryRuleCase{
		{
			id: "postconstruct", file: "src/main/java/com/app/boot/KeyWarmup.java", needle: `getInstance("SHA-256")`,
			reachability: graphfrag.ReachabilityReachable, rootKind: callgraph.RootKindFrameworkEntry, first: "KeyWarmup.warmUp",
		},
		{
			id: "bean", file: "src/main/java/com/app/boot/CryptoConfig.java", needle: `getInstance("AES")`,
			reachability: graphfrag.ReachabilityReachable, rootKind: callgraph.RootKindFrameworkEntry, first: "CryptoConfig.sessionKeys",
		},
		{
			id: "servlet", file: "src/main/java/com/app/web/LegacyExportServlet.java", needle: `getInstance("DES`,
			reachability: graphfrag.ReachabilityReachable, rootKind: callgraph.RootKindFrameworkEntry, first: "LegacyExportServlet.doPost",
		},
		{
			id: "websocket", file: "src/main/java/com/app/ws/ChatEndpoint.java", needle: `getInstance("MD5")`,
			reachability: graphfrag.ReachabilityReachable, rootKind: callgraph.RootKindFrameworkEntry, first: "ChatEndpoint.onMessage",
		},
		{
			id: "helper", file: "src/main/java/com/app/ws/AuditFeed.java", needle: `getInstance("SHA-1")`,
			reachability: graphfrag.ReachabilityUnreachable,
		},
		{
			id: "on-demand-import", file: "src/main/java/com/app/jobs/Rotation.java", needle: `getInstance("SHA-384")`,
			reachability: graphfrag.ReachabilityReachable, rootKind: callgraph.RootKindFrameworkEntry, first: "Rotation.rotate",
		},
		{
			id: "qualified-annotation", file: "src/main/java/com/app/jobs/Rotation.java", needle: `getInstance("SHA-224")`,
			reachability: graphfrag.ReachabilityReachable, rootKind: callgraph.RootKindFrameworkEntry, first: "Rotation.onKey",
		},
		// @PostConstruct imported from org.acme.lifecycle, not jakarta.annotation.
		{
			id: "unrelated-annotation", file: "src/main/java/com/app/boot/LocalHooks.java", needle: `getInstance("SHA-512")`,
			reachability: graphfrag.ReachabilityUnreachable,
		},
	}
	checkEntryRules(t, entryRulesFixture(t, "java", "java", "java", callgraph.NewJavaParser(), cases), cases)
}

// TestExportCallGraph_NodeEntryPoints: route handlers, Next.js and NestJS
// handlers, React components reached through JSX, the package entry and
// require.main === module are where JavaScript and TypeScript chains start. A
// function written inline as an argument runs when the call it is passed to
// runs, so crypto in a Promise executor is reached through the function that
// creates the promise. A .get(path, fn) on a receiver no router package
// provides is not a route.
func TestExportCallGraph_NodeEntryPoints(t *testing.T) {
	t.Parallel()
	reachable := graphfrag.ReachabilityReachable
	cases := []entryRuleCase{
		// app.post('/sessions', (req, res) => signSession(..))
		{id: "route-inline", file: "src/security/tokens.ts", needle: `createHash('sha256')`, reachability: reachable, rootKind: callgraph.RootKindFrameworkEntry, first: "server.<anonymous>@8:"},
		// crypto directly in the route's arrow
		{id: "route-own", file: "src/server.ts", needle: `createHash('sha1')`, reachability: reachable, rootKind: callgraph.RootKindFrameworkEntry, first: "server.<anonymous>@12:"},
		// app.get('/export', exportHandler), exportHandler imported
		{id: "route-ref", file: "src/routes/export.ts", needle: `createHash('md5')`, reachability: reachable, rootKind: callgraph.RootKindFrameworkEntry, first: "export.exportHandler"},
		// app.listen(8080, () => warmCache()) at the top of the package entry
		{id: "listen-callback", file: "src/security/tokens.ts", needle: `createHash('sha384')`, reachability: reachable, rootKind: callgraph.RootKindMain, first: "server.<module>"},
		{id: "exported-uncalled", file: "src/security/tokens.ts", needle: `createHash('md4')`, reachability: graphfrag.ReachabilityUnreachable},
		// app.listen(8080, () => fetchLegacy()): fetchLegacy creates the
		// promise whose executor holds the crypto. Nothing calling
		// fetchLegacy would make it dead code: the package has entry points.
		{id: "promise-executor", file: "src/security/tokens.ts", needle: `createHash('ripemd160')`, reachability: reachable, rootKind: callgraph.RootKindMain, first: "server.<module>"},
		// AccountPage renders <Statements/>, which calls avatarUrl
		{id: "jsx", file: "src/lib/avatar.ts", needle: `createHash('md5')`, reachability: reachable, rootKind: callgraph.RootKindFrameworkEntry, first: "AccountPage.AccountPage"},
		{id: "next-route", file: "src/app/api/keys/route.ts", needle: `createHash('sha224')`, reachability: reachable, rootKind: callgraph.RootKindFrameworkEntry, first: "route.POST"},
		// The route imports its helper through a tsconfig paths alias (@/).
		{id: "next-route-alias", file: "src/security/sign.ts", needle: `createHash('sha3-384')`, reachability: reachable, rootKind: callgraph.RootKindFrameworkEntry, first: "route.POST"},
		{id: "nest", file: "src/keys.controller.ts", needle: `createHash('sha512')`, reachability: reachable, rootKind: callgraph.RootKindFrameworkEntry, first: "KeysController.rotate"},
		{id: "require-main", file: "src/cli.js", needle: `createHash('sha512-256')`, reachability: reachable, rootKind: callgraph.RootKindMain, first: "cli.<module>"},
		{id: "library-export", file: "packages/hashlib/lib/index.js", needle: `createHash('sha3-256')`, reachability: reachable, rootKind: callgraph.RootKindFrameworkEntry, first: "fingerprint"},
		// memo.get('/session', () => ..): memo comes from no router package,
		// so the callback is called by the module that passes it, not a route.
		// package.json scripts: `tsx scripts/seed.ts` behind an env assignment,
		// `node ./scripts/build.cjs --minify` after `tsc &&`.
		{id: "script-tsx", file: "scripts/seed.ts", needle: `createHash('sha256')`, reachability: reachable, rootKind: callgraph.RootKindMain, first: "seed.<module>"},
		{id: "script-chained", file: "scripts/build.cjs", needle: `createHash('sha1')`, reachability: reachable, rootKind: callgraph.RootKindMain, first: "build.<module>"},
		// A shebang naming node (with env -S and flags) or bun. cli.mjs and cli.ts
		// share a stem: each keeps its own top level.
		{id: "shebang-mjs", file: "scripts/cli.mjs", needle: `createHash('md5')`, reachability: reachable, rootKind: callgraph.RootKindMain, first: "cli.mjs.<module>"},
		{id: "shebang-ts", file: "scripts/cli.ts", needle: `createHash('sha384')`, reachability: reachable, rootKind: callgraph.RootKindMain, first: "cli.<module>"},
		// A plain module, a file only eslint or jest names, and a shebang
		// naming python are not script entries.
		{id: "script-plain", file: "scripts/helper.js", needle: `createHash('sha224')`, reachability: graphfrag.ReachabilityUnreachable},
		{id: "script-eslint", file: "scripts/linted.js", needle: `createHash('sha512')`, reachability: graphfrag.ReachabilityUnreachable},
		{id: "script-jest", file: "scripts/tested.js", needle: `createHash('sha3-512')`, reachability: graphfrag.ReachabilityUnreachable},
		{id: "shebang-python", file: "scripts/legacy.js", needle: `createHash('ripemd160')`, reachability: graphfrag.ReachabilityUnreachable},
		// serverless.yml names src/lambda/sign.handler: Lambda calls it; its
		// other export, which no config names, is dead code.
		{id: "lambda-serverless", file: "src/lambda/sign.ts", needle: `createHash('sha3-256')`, reachability: reachable, rootKind: callgraph.RootKindFrameworkEntry, first: "sign.handler"},
		{id: "lambda-unlisted", file: "src/lambda/sign.ts", needle: `createHash('sha512-256')`, reachability: graphfrag.ReachabilityUnreachable},
		{id: "not-a-router", file: "src/cache/warm.ts", needle: `createHash('sha512-224')`, reachability: reachable, rootKind: callgraph.RootKindNoCallers, first: "warm.<module>"},
	}
	checkEntryRules(t, entryRulesFixture(t, "node", "node", "typescript", callgraph.NewNodeParser(), cases), cases)
}

// TestExportCallGraph_PythonEntryPoints: Flask and FastAPI routes, Celery
// tasks, click commands, Django views wired in urls.py and class-based view
// methods, a __main__ guard and the project's console scripts are entry
// points, so crypto written directly in them is reachable. A command
// decorator from neither click nor typer is not an entry point.
func TestExportCallGraph_PythonEntryPoints(t *testing.T) {
	t.Parallel()
	reachable := graphfrag.ReachabilityReachable
	framework := callgraph.RootKindFrameworkEntry
	cases := []entryRuleCase{
		{id: "flask", file: "src/shop/app.py", needle: "hashlib.sha1(", reachability: reachable, rootKind: framework, first: "digest"},
		{id: "fastapi", file: "src/shop/api/routes.py", needle: "hashlib.md5(", reachability: reachable, rootKind: framework, first: "health"},
		{id: "apirouter", file: "src/shop/api/routes.py", needle: "hashlib.sha224(", reachability: reachable, rootKind: framework, first: "create_order"},
		{id: "celery", file: "src/shop/tasks.py", needle: "hashlib.sha384(", reachability: reachable, rootKind: framework, first: "reconcile"},
		{id: "orphan", file: "src/shop/tasks.py", needle: "hashlib.sha3_256(", reachability: graphfrag.ReachabilityUnreachable},
		{id: "click", file: "src/shop/commands.py", needle: "hashlib.blake2b(", reachability: reachable, rootKind: framework, first: "export"},
		// @commands.command() where commands comes from the application, not
		// from click or typer.
		{id: "not-click", file: "src/shop/plugins.py", needle: "hashlib.sha3_512(", reachability: graphfrag.ReachabilityUnreachable},
		{id: "django-urls", file: "src/shop/web/views.py", needle: "hashlib.sha256(", reachability: reachable, rootKind: framework, first: "receipt"},
		{id: "django-cbv", file: "src/shop/web/views.py", needle: "hashlib.blake2s(", reachability: reachable, rootKind: framework, first: "RefundView"},
		// A RunPython callback is reached from the class body of a Migration
		// under a migrations directory, also a nested one; the same class in a
		// module outside one is not an entry point: its class body runs when
		// its module is imported, the no_callers root.
		{id: "migration", file: "src/shop/migrations/0001_seed.py", needle: "hashlib.sha3_384(", reachability: reachable, rootKind: framework, first: "Migration"},
		{id: "migration-nested", file: "src/shop/migrations/sub/0002_nested.py", needle: "hashlib.sha3_224(", reachability: reachable, rootKind: framework, first: "Migration"},
		{id: "migration-elsewhere", file: "src/shop/ledger.py", needle: "hashlib.pbkdf2_hmac(", reachability: reachable, rootKind: callgraph.RootKindNoCallers, first: "ledger.<module>"},
		// Since graph-algo-py-47 (reach v0.75.0) the body of
		// `if __name__ == "__main__":` is its own main root, <main>, not the
		// module body.
		{id: "main-guard", file: "src/shop/batch.py", needle: "hashlib.shake_128(", reachability: reachable, rootKind: callgraph.RootKindMain, first: "batch.<main>"},
		{id: "console-script", file: "src/shop/cli.py", needle: "hashlib.sha512(", reachability: reachable, rootKind: callgraph.RootKindMain, first: "rotate_keys"},
		// Handlers registered by call: the handler as a keyword (view_func=,
		// endpoint=) or a positional argument after the path.
		{id: "flask-add-url-rule", file: "src/shop/registered/flask_rules.py", needle: "hashlib.sha1(", reachability: reachable, rootKind: framework, first: "fingerprint", entryRule: "python/flask:registration_call:add_url_rule"},
		{id: "blueprint-add-url-rule", file: "src/shop/registered/flask_rules.py", needle: "hashlib.sha256(", reachability: reachable, rootKind: framework, first: "rotate", entryRule: "python/flask:registration_call:add_url_rule"},
		// add_url_rule on an application object that comes from neither Flask
		// nor a Blueprint: the handler is not an entry point, so the crypto
		// written in it is not reached.
		{id: "not-flask-add-url-rule", file: "src/shop/registered/flask_rules.py", needle: "hashlib.md5(", reachability: graphfrag.ReachabilityUnreachable},
		{id: "registered-helper", file: "src/shop/registered/flask_rules.py", needle: "hashlib.sha512(", reachability: graphfrag.ReachabilityUnreachable},
		{id: "fastapi-add-api-route", file: "src/shop/registered/fastapi_rules.py", needle: "hashlib.sha1(", reachability: reachable, rootKind: framework, first: "fingerprint", entryRule: "python/fastapi:registration_call:add_api_route"},
		{id: "apirouter-add-api-route", file: "src/shop/registered/fastapi_rules.py", needle: "hashlib.sha256(", reachability: reachable, rootKind: framework, first: "sign", entryRule: "python/fastapi:registration_call:add_api_route"},
		{id: "fastapi-add-api-websocket-route", file: "src/shop/registered/fastapi_rules.py", needle: "hashlib.sha384(", reachability: reachable, rootKind: framework, first: "stream", entryRule: "python/fastapi:registration_call:add_api_route"},
		{id: "starlette-add-route", file: "src/shop/registered/starlette_rules.py", needle: "hashlib.sha1(", reachability: reachable, rootKind: framework, first: "homepage", entryRule: "python/starlette:registration_call:add_route"},
		{id: "starlette-add-route-keyword", file: "src/shop/registered/starlette_rules.py", needle: "hashlib.sha384(", reachability: reachable, rootKind: framework, first: "status", entryRule: "python/starlette:registration_call:add_route"},
		{id: "starlette-add-websocket-route", file: "src/shop/registered/starlette_rules.py", needle: "hashlib.sha256(", reachability: reachable, rootKind: framework, first: "feed", entryRule: "python/starlette:registration_call:add_route"},
		// alembic runs upgrade and downgrade of a migration under versions/,
		// in a file that imports alembic; the same name elsewhere, without
		// the import, is dead code in an application.
		{id: "alembic-upgrade", file: "src/shop/versions/a1b2_rotate.py", needle: "hashlib.sha3_256(", reachability: reachable, rootKind: framework, first: "upgrade", entryRule: "python/alembic:file_convention:versions:upgrade"},
		{id: "not-alembic", file: "src/shop/notversions/a1b2_plain.py", needle: "hashlib.sha3_512(", reachability: graphfrag.ReachabilityUnreachable},
		// aiohttp routes registered in setup_routes(app), app a parameter.
		{id: "aiohttp-add-get", file: "src/shop/aiohttp_routes.py", needle: "hashlib.blake2b(", reachability: reachable, rootKind: framework, first: "checksum", entryRule: "python/aiohttp:registration_call:add_get"},
		{id: "django-command", file: "src/shop/management/commands/rekey.py", needle: "hashlib.blake2s(", reachability: reachable, rootKind: framework, first: "handle", entryRule: "python/django:supertype:handle"},
		// The SAM template names shop.lambda_sign.handler under CodeUri src/.
		{id: "lambda-sam", file: "src/shop/lambda_sign.py", needle: "hashlib.sha3_384(", reachability: reachable, rootKind: framework, first: "handler", entryRule: "aws-lambda/sam"},
		{id: "lambda-sam-unlisted", file: "src/shop/lambda_sign.py", needle: "hashlib.shake_128(", reachability: graphfrag.ReachabilityUnreachable},
		{id: "pydantic-validator", file: "src/shop/schemas.py", needle: "hashlib.sha224(", reachability: reachable, rootKind: framework, first: "check_digest", entryRule: "python/pydantic:decorator:field_validator"},
	}
	checkEntryRules(t, entryRulesFixture(t, "python", "python", "python", callgraph.NewPythonParser(), cases), cases)
}

// TestExportCallGraph_GoEntryPoints: init functions and package variable
// initializers, net/http handlers registered by name, through
// http.HandlerFunc or as a method value, ServeHTTP methods, gRPC service
// methods and cobra command functions are entry points, so crypto written
// directly in them is reachable. A method value is matched on its receiver's
// type, so a method of the same name on another type is not an entry point.
func TestExportCallGraph_GoEntryPoints(t *testing.T) {
	t.Parallel()
	reachable := graphfrag.ReachabilityReachable
	framework := callgraph.RootKindFrameworkEntry
	cases := []entryRuleCase{
		{id: "init", file: "main.go", needle: "sha256.Sum256(", reachability: reachable, rootKind: callgraph.RootKindMain, first: "<init:"},
		{id: "varinit", file: "main.go", needle: "sha256.Sum224(", reachability: reachable, rootKind: callgraph.RootKindMain, first: "<varinit:"},
		{id: "handlefunc", file: "handlers.go", needle: "md5.Sum(", reachability: reachable, rootKind: framework, first: "digest"},
		{id: "handlerfunc", file: "handlers.go", needle: "sha1.Sum(", reachability: reachable, rootKind: framework, first: "legacy"},
		{id: "method-value", file: "handlers.go", needle: "sha512.Sum512(", reachability: reachable, rootKind: framework, first: "sign"},
		// audit.sign has the name of the registered api.sign, but nothing
		// registers an audit.
		{id: "same-name-method", file: "handlers.go", needle: "md5.New()", reachability: graphfrag.ReachabilityUnreachable},
		{id: "servehttp", file: "handlers.go", needle: "hmac.New(", reachability: reachable, rootKind: framework, first: "ServeHTTP"},
		{id: "orphan", file: "handlers.go", needle: "sha512.Sum384(", reachability: graphfrag.ReachabilityUnreachable},
		{id: "grpc", file: "grpc.go", needle: "sha512.Sum512_256(", reachability: reachable, rootKind: framework, first: "Rotate"},
		{id: "cobra", file: "cmd.go", needle: "sha512.Sum512_224(", reachability: reachable, rootKind: framework, first: "runExport"},
	}
	checkEntryRules(t, entryRulesFixture(t, "golang", "go", "go", callgraph.NewGoParser(), cases), cases)
}

// TestExportCallGraph_GoGRPCRegisteredServer: the methods of the value passed
// to a generated Register<Service>Server (or Register<Service>HandlerServer)
// are entry points, found through a composite literal, a constructor that
// returns the generated interface, or a local variable. When the interface is
// in the tree only its methods count; otherwise the methods with a gRPC
// signature. Methods that are not the service's, other types and a value of an
// unknown type stay unreachable.
func TestExportCallGraph_GoGRPCRegisteredServer(t *testing.T) {
	t.Parallel()
	reachable := graphfrag.ReachabilityReachable
	unreachable := graphfrag.ReachabilityUnreachable
	framework := callgraph.RootKindFrameworkEntry
	cases := []entryRuleCase{
		{id: "foo-unary", file: "foo_impl.go", needle: "sha256.Sum256(", reachability: reachable, rootKind: framework, first: "Encrypt"},
		{id: "foo-stream", file: "foo_impl.go", needle: "sha256.Sum224(", reachability: reachable, rootKind: framework, first: "Watch"},
		{id: "foo-not-in-interface", file: "foo_impl.go", needle: "sha256.New()", reachability: unreachable},
		{id: "foo-unregistered-type", file: "foo_impl.go", needle: "sha256.New224()", reachability: unreachable},
		{id: "bar-ctor-sign", file: "bar_impl.go", needle: "sha512.Sum512(", reachability: reachable, rootKind: framework, first: "Sign"},
		{id: "bar-ctor-verify", file: "bar_impl.go", needle: "sha512.Sum384(", reachability: reachable, rootKind: framework, first: "Verify"},
		{id: "bar-no-grpc-signature", file: "bar_impl.go", needle: "sha512.Sum512_256(", reachability: unreachable},
		{id: "bar-unexported", file: "bar_impl.go", needle: "sha512.Sum512_224(", reachability: unreachable},
		{id: "baz-gateway", file: "bar_impl.go", needle: "sha512.New()", reachability: reachable, rootKind: framework, first: "Hash"},
		{id: "quux-interface-typed", file: "bar_impl.go", needle: "sha512.New512_256()", reachability: reachable, rootKind: framework, first: "Hash"},
		{id: "other-interface-producer", file: "bar_impl.go", needle: "sha512.New512_224()", reachability: unreachable},
		{id: "quux-mock-by-path", file: "mocks/quux.go", needle: "sha512.New512_384()", reachability: unreachable},
		{id: "quux-mock-by-name", file: "bar_impl.go", needle: `sha512.Sum512_256([]byte("mock"))`, reachability: unreachable},
		{id: "quux-uncalled-producer", file: "bar_impl.go", needle: `sha512.Sum512_224([]byte("alt"))`, reachability: unreachable},
		{id: "multi-registrar", file: "bar_impl.go", needle: `sha512.Sum512_224([]byte("multi"))`, reachability: reachable, rootKind: framework, first: "Hash"},
		{id: "external-helper-registrar", file: "bar_impl.go", needle: `sha512.Sum512_224([]byte("helper"))`, reachability: reachable, rootKind: framework, first: "Hash"},
		{id: "http-registrar", file: "bar_impl.go", needle: "sha512.New384(nil)", reachability: unreachable},
		{id: "no-evidence", file: "bar_impl.go", needle: "sha512.New512_224(nil)", reachability: unreachable},
		{id: "stream-of-service", file: "bar_impl.go", needle: "sha512.Sum512_256(nil)", reachability: reachable, rootKind: framework, first: "Watch"},
		{id: "stream-of-other-service", file: "bar_impl.go", needle: "sha512.Sum384(nil)", reachability: unreachable},
		{id: "qux-unknown", file: "bar_impl.go", needle: "sha512.New384()", reachability: unreachable},
	}
	packages := map[string]string{
		"example.com/grpcreg/gen/foo": "gen/foo",
		"example.com/grpcreg/mocks":   "mocks",
	}
	checkEntryRules(t, entryRulesFixturePackages(t, "golang_grpc", "go", "go", callgraph.NewGoParser(), cases, packages), cases)
}

// TestExportCallGraph_MainInOtherLanguages: a C, C++ or Rust main is a
// program entry point, so crypto written directly in it is reachable.
func TestExportCallGraph_MainInOtherLanguages(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		dir, ecosystem, language, file, needle string
		parser                                 callgraph.Parser
	}{
		{"c", "c", "c", "main.c", "EVP_md5()", callgraph.NewCParser()},
		{"cpp", "cpp", "cpp", "main.cpp", "EVP_sha1()", callgraph.NewCPPParser()},
		{"rust", "rust", "rust", "src/main.rs", "Sha256::digest(", callgraph.NewRustParser()},
	} {
		cases := []entryRuleCase{{
			id: tc.dir, file: tc.file, needle: tc.needle,
			reachability: graphfrag.ReachabilityReachable, rootKind: callgraph.RootKindMain, first: "main",
		}}
		checkEntryRules(t, entryRulesFixture(t, tc.dir, tc.ecosystem, tc.language, tc.parser, cases), cases)
	}
}
