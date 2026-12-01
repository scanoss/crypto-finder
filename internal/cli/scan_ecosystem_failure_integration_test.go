// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// pypiRateLimitedAPIStub answers the npm request as fallbackAPIStub does and
// refuses every request that asks for a PyPI dependency with 429.
func pypiRateLimitedAPIStub(t *testing.T) *httptest.Server {
	t.Helper()
	npm := fallbackAPIStub(t)
	t.Cleanup(npm.Close)
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if bytes.Contains(body, []byte(`"pkg:pypi/`)) {
			http.Error(w, "rate limited", http.StatusTooManyRequests)
			return
		}
		forward, err := http.NewRequestWithContext(r.Context(), r.Method, npm.URL+r.URL.Path, bytes.NewReader(body))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		forward.Header = r.Header.Clone()
		resp, err := http.DefaultClient.Do(forward)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
}

// A target with npm and Python dependencies whose Python request the API
// refuses keeps the npm dependency findings, whichever ecosystem is the
// primary one: the scan completes, the dependencies phase lists node as
// resolved and python as skipped with reason resolution_failed and the
// failure's code. A target whose every ecosystem fails still fails the scan.
func TestScanKeepsEcosystemsWhenAnotherEcosystemsRequestFails(t *testing.T) {
	if testing.Short() {
		t.Skip("requires a compiled CLI")
	}
	binary := buildProgressCryptoFinder(t)
	dir := t.TempDir()
	ruleset := nodeDependencyRuleset(t, dir)
	project := filepath.Join(dir, "project")
	writeAnnotateCardsFile(t, filepath.Join(project, "package.json"),
		`{"name":"app","main":"index.js","dependencies":{"acme-sign":"^2.0.0"}}`)
	writeAnnotateCardsFile(t, filepath.Join(project, "package-lock.json"), `{"name":"app","lockfileVersion":3,"packages":{
"":{"name":"app","dependencies":{"acme-sign":"^2.0.0"}},
"node_modules/acme-sign":{"version":"2.0.1"}}}`)
	writeAnnotateCardsFile(t, filepath.Join(project, "index.js"), `const signer = require("acme-sign");

function viaDependency(x) {
  return signer.sign(x);
}

viaDependency("x");
`)
	writeAnnotateCardsFile(t, filepath.Join(project, "node_modules", "acme-sign", "package.json"), `{"name":"acme-sign","version":"2.0.1","main":"index.js"}`)
	writeAnnotateCardsFile(t, filepath.Join(project, "node_modules", "acme-sign", "index.js"), `const h = require("acme-hash");

exports.sign = function (x) {
  return h.digest(x);
};
`)
	writeAnnotateCardsFile(t, filepath.Join(project, "requirements.txt"), "pyjwt==2.10.1\n")
	writeAnnotateCardsFile(t, filepath.Join(project, "app", "__init__.py"), "")
	writeAnnotateCardsFile(t, filepath.Join(project, "app", "auth.py"), "import jwt\n\n\ndef token(key):\n    return jwt.encode({\"sub\": \"x\"}, key, algorithm=\"HS256\")\n")

	server := pypiRateLimitedAPIStub(t)
	defer server.Close()

	scan := func(name, languages string) (map[string]bool, map[string]any, string, error) {
		t.Helper()
		out := filepath.Join(dir, name)
		cmd := exec.CommandContext(t.Context(), binary,
			"scan", "--no-remote-rules", "--rules-dir", ruleset, "--languages", languages, "--progress",
			"--scan-dependencies", "--api-url", server.URL, "--api-key", "test", "--allow-http",
			"--offline-cache-dir", filepath.Join(dir, "cache"),
			"--output", out+".json", "--export-callgraph", out+".callgraph.json", project)
		cmd.Env = append(progressTestEnv(dir), "VIRTUAL_ENV=")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			return nil, nil, stderr.String(), err
		}
		var report struct {
			Findings []struct {
				FilePath            string `json:"file_path"`
				CryptographicAssets []struct {
					DependencyInfo *struct {
						Module, Version string
					} `json:"dependency_info"`
				} `json:"cryptographic_assets"`
			} `json:"findings"`
		}
		readPythonScanJSON(t, out+".json", &report)
		got := map[string]bool{}
		for _, f := range report.Findings {
			for _, a := range f.CryptographicAssets {
				if a.DependencyInfo != nil {
					got[f.FilePath+" "+a.DependencyInfo.Module+"@"+a.DependencyInfo.Version] = true
				}
			}
		}
		var details map[string]any
		for _, line := range strings.Split(strings.TrimSpace(stderr.String()), "\n") {
			var event map[string]any
			if json.Unmarshal([]byte(line), &event) == nil && event["phase"] == "dependencies" && event["status"] == "completed" {
				details, _ = event["details"].(map[string]any)
			}
		}
		return got, details, stderr.String(), nil
	}

	wantSkipped := []any{map[string]any{"ecosystem": "python", "reason": "resolution_failed", "error_code": "dependency_resolution_failed"}}
	for _, languages := range []string{"javascript,python", "python,javascript"} {
		got, details, stderr, err := scan(strings.ReplaceAll(languages, ",", "-"), languages)
		if err != nil {
			t.Fatalf("--languages %s: scan failed: %v\n%s", languages, err, stderr)
		}
		if want := map[string]bool{"index.js acme-sign@2.0.1": true}; !reflect.DeepEqual(got, want) {
			t.Errorf("--languages %s: dependency findings\n got %v\nwant %v\nstderr:\n%s", languages, got, want, stderr)
		}
		if !reflect.DeepEqual(details["ecosystems"], []any{"node"}) || !reflect.DeepEqual(details["ecosystems_skipped"], wantSkipped) {
			t.Errorf("--languages %s: ecosystems %v, ecosystems_skipped %v; want [node] and %v", languages, details["ecosystems"], details["ecosystems_skipped"], wantSkipped)
		}
	}

	if _, _, stderr, err := scan("python-only", "python"); err == nil || !strings.Contains(stderr, "dependency_resolution_failed") {
		t.Errorf("a scan whose only ecosystem fails: err %v, want dependency_resolution_failed\nstderr:\n%s", err, stderr)
	}
}

// An ecosystem with nothing pinned sends no request, so it is not a success
// that keeps a scan alive: when every request that was sent fails, the scan
// still fails with dependency_resolution_failed, as a scan of that one
// ecosystem alone does.
func TestScanFailsWhenEveryRequestSentFails(t *testing.T) {
	if testing.Short() {
		t.Skip("requires a compiled CLI")
	}
	binary := buildProgressCryptoFinder(t)
	dir := t.TempDir()
	ruleset := nodeDependencyRuleset(t, dir)
	project := filepath.Join(dir, "project")
	writeAnnotateCardsFile(t, filepath.Join(project, "package.json"), `{"name":"app","main":"index.js"}`)
	writeAnnotateCardsFile(t, filepath.Join(project, "package-lock.json"), `{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app"}}}`)
	writeAnnotateCardsFile(t, filepath.Join(project, "index.js"), "console.log(\"x\");\n")
	writeAnnotateCardsFile(t, filepath.Join(project, "requirements.txt"), "pyjwt==2.10.1\n")
	writeAnnotateCardsFile(t, filepath.Join(project, "app", "__init__.py"), "")
	writeAnnotateCardsFile(t, filepath.Join(project, "app", "auth.py"), "import jwt\n\n\ndef token(key):\n    return jwt.encode({\"sub\": \"x\"}, key, algorithm=\"HS256\")\n")

	server := pypiRateLimitedAPIStub(t)
	defer server.Close()

	out := filepath.Join(dir, "out")
	cmd := exec.CommandContext(t.Context(), binary,
		"scan", "--no-remote-rules", "--rules-dir", ruleset, "--languages", "javascript,python", "--progress",
		"--scan-dependencies", "--api-url", server.URL, "--api-key", "test", "--allow-http",
		"--offline-cache-dir", filepath.Join(dir, "cache"),
		"--output", out+".json", "--export-callgraph", out+".callgraph.json", project)
	cmd.Env = append(progressTestEnv(dir), "VIRTUAL_ENV=")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil || !strings.Contains(stderr.String(), "dependency_resolution_failed") {
		t.Errorf("an empty npm closure beside a refused Python request: err %v, want the scan to fail with dependency_resolution_failed\nstderr:\n%s", err, stderr.String())
	}
}
