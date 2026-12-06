package scan

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDetectRootModule(t *testing.T) {
	t.Parallel()

	t.Run("go", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/app\n"), 0o600); err != nil {
			t.Fatalf("write go.mod: %v", err)
		}
		if got := DetectRootModule(dir, "go"); got != "example.com/app" {
			t.Fatalf("DetectRootModule(go) = %q, want example.com/app", got)
		}
	})

	// gopkg.in/yaml.v3 declares `module "gopkg.in/yaml.v3"`: the root module,
	// which names the scanned packages, is the unquoted path importers write,
	// and a comment after the path is not part of it.
	for name, tc := range map[string]struct{ gomod, want string }{
		"go-quoted-path":       {"module \"gopkg.in/yaml.v3\"\n", "gopkg.in/yaml.v3"},
		"go-trailing-comment":  {"module example.com/app // the app\n", "example.com/app"},
		"go-quoted-commented":  {"// header\nmodule \"example.com/quoted.v2\" // c\n\ngo 1.21\n", "example.com/quoted.v2"},
		"go-plain-with-blocks": {"module example.com/app\n\nrequire (\n\texample.com/lib v1.0.0\n)\n", "example.com/app"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(tc.gomod), 0o600); err != nil {
				t.Fatalf("write go.mod: %v", err)
			}
			if got := DetectRootModule(dir, "go"); got != tc.want {
				t.Fatalf("DetectRootModule(go) = %q, want %q", got, tc.want)
			}
		})
	}

	t.Run("go-missing-module-is-empty", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "go-repo")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir repo: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("require example.com/lib v1.0.0\n"), 0o600); err != nil {
			t.Fatalf("write go.mod: %v", err)
		}
		if got := DetectRootModule(dir, "go"); got != "" {
			t.Fatalf("DetectRootModule(go without module line) = %q, want empty: the directory name is not a module", got)
		}
	})

	t.Run("java-group-id", func(t *testing.T) {
		dir := t.TempDir()
		pom := `<project><groupId>com.acme</groupId><artifactId>demo</artifactId></project>`
		if err := os.WriteFile(filepath.Join(dir, "pom.xml"), []byte(pom), 0o600); err != nil {
			t.Fatalf("write pom.xml: %v", err)
		}
		if got := DetectRootModule(dir, "java"); got != "com.acme:demo" {
			t.Fatalf("DetectRootModule(java) = %q, want com.acme:demo", got)
		}
	})

	t.Run("java-parent-group-id", func(t *testing.T) {
		dir := t.TempDir()
		pom := `<project><parent><groupId>org.parent</groupId></parent><artifactId>demo</artifactId></project>`
		if err := os.WriteFile(filepath.Join(dir, "pom.xml"), []byte(pom), 0o600); err != nil {
			t.Fatalf("write pom.xml: %v", err)
		}
		if got := DetectRootModule(dir, "java"); got != "org.parent:demo" {
			t.Fatalf("DetectRootModule(java parent) = %q, want org.parent:demo", got)
		}
	})

	t.Run("java-artifact-id-fallback", func(t *testing.T) {
		dir := t.TempDir()
		pom := `<project><artifactId>demo-artifact</artifactId></project>`
		if err := os.WriteFile(filepath.Join(dir, "pom.xml"), []byte(pom), 0o600); err != nil {
			t.Fatalf("write pom.xml: %v", err)
		}
		if got := DetectRootModule(dir, "java"); got != "demo-artifact" {
			t.Fatalf("DetectRootModule(java artifact) = %q, want demo-artifact", got)
		}
	})

	t.Run("java-group-and-artifact-id-multi-module-groupid", func(t *testing.T) {
		dir := t.TempDir()
		pom := `<project><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId></project>`
		if err := os.WriteFile(filepath.Join(dir, "pom.xml"), []byte(pom), 0o600); err != nil {
			t.Fatalf("write pom.xml: %v", err)
		}
		if got := DetectRootModule(dir, "java"); got != "org.bouncycastle:bcprov-jdk18on" {
			t.Fatalf("DetectRootModule(java multi-module groupid) = %q, want org.bouncycastle:bcprov-jdk18on", got)
		}
	})

	t.Run("java-invalid-xml-is-empty", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "java-repo")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir repo: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "pom.xml"), []byte("<project>"), 0o600); err != nil {
			t.Fatalf("write pom.xml: %v", err)
		}
		if got := DetectRootModule(dir, "java"); got != "" {
			t.Fatalf("DetectRootModule(java invalid xml) = %q, want empty: the directory name is not a module", got)
		}
	})

	t.Run("java-gradle-settings", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "settings.gradle"), []byte(`rootProject.name = 'gradle-demo'`), 0o600); err != nil {
			t.Fatalf("write settings.gradle: %v", err)
		}
		if got := DetectRootModule(dir, "java"); got != "gradle-demo" {
			t.Fatalf("DetectRootModule(java gradle) = %q, want gradle-demo", got)
		}
	})

	t.Run("java-gradle-kts-settings", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "settings.gradle.kts"), []byte(`rootProject.name = "gradle-kts-demo"`), 0o600); err != nil {
			t.Fatalf("write settings.gradle.kts: %v", err)
		}
		if got := DetectRootModule(dir, "java"); got != "gradle-kts-demo" {
			t.Fatalf("DetectRootModule(java gradle kts) = %q, want gradle-kts-demo", got)
		}
	})

	t.Run("rust", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "Cargo.toml"), []byte("[package]\nname = \"rust-demo\"\n"), 0o600); err != nil {
			t.Fatalf("write Cargo.toml: %v", err)
		}
		if got := DetectRootModule(dir, "rust"); got != "rust_demo" {
			t.Fatalf("DetectRootModule(rust) = %q, want rust_demo", got)
		}
	})

	// A hyphenated manifest name (Cargo allows it) is not the crate identifier
	// code references -- Cargo itself substitutes underscores -- so scanning
	// this crate as itself must yield the same identity a consumer's
	// `use aes_gcm::...` resolves to, or no contract can ever match it.
	t.Run("rust-hyphenated-name-becomes-the-crate-identifier", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "Cargo.toml"), []byte("[package]\nname = \"aes-gcm\"\n"), 0o600); err != nil {
			t.Fatalf("write Cargo.toml: %v", err)
		}
		if got := DetectRootModule(dir, "rust"); got != "aes_gcm" {
			t.Fatalf("DetectRootModule(rust hyphenated) = %q, want aes_gcm", got)
		}
	})

	t.Run("python", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "pyproject.toml"), []byte("[project]\nname = 'py-demo'\n"), 0o600); err != nil {
			t.Fatalf("write pyproject.toml: %v", err)
		}
		if got := DetectRootModule(dir, "python"); got != "" {
			t.Fatalf("DetectRootModule(python) = %q, want empty", got)
		}
	})

	t.Run("python-poetry", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "pyproject.toml"), []byte("[tool.poetry]\nname = 'poetry-demo'\n"), 0o600); err != nil {
			t.Fatalf("write pyproject.toml: %v", err)
		}
		if got := DetectRootModule(dir, "python"); got != "" {
			t.Fatalf("DetectRootModule(python poetry) = %q, want empty", got)
		}
	})

	t.Run("empty-ecosystem-is-empty", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "plain-repo")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir repo: %v", err)
		}
		if got := DetectRootModule(dir, ""); got != "" {
			t.Fatalf("DetectRootModule(empty ecosystem) = %q, want empty: the directory name is not a module", got)
		}
	})

	t.Run("node-package-json-name", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"@scope/demo-lib","version":"1.0.0"}`), 0o600); err != nil {
			t.Fatalf("write package.json: %v", err)
		}
		if got := DetectRootModule(dir, "node"); got != "@scope/demo-lib" {
			t.Fatalf("DetectRootModule(node) = %q, want @scope/demo-lib", got)
		}
	})

	t.Run("node-package-json-without-name-is-empty", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "node-repo")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir repo: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"private":true}`), 0o600); err != nil {
			t.Fatalf("write package.json: %v", err)
		}
		if got := DetectRootModule(dir, "node"); got != "" {
			t.Fatalf("DetectRootModule(node without name) = %q, want empty: the directory name is not a module", got)
		}
	})

	t.Run("c-and-cpp-have-no-manifest-and-are-empty", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "pkg_generic_libfoo-1.0-123")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir repo: %v", err)
		}
		for _, ecosystem := range []string{"c", "cpp"} {
			if got := DetectRootModule(dir, ecosystem); got != "" {
				t.Fatalf("DetectRootModule(%s) = %q, want empty: the directory name is not a module", ecosystem, got)
			}
		}
	})

	t.Run("python-unique-package-dir", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "nacl"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "nacl", "__init__.py"), []byte(""), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := DetectRootModule(dir, "python"); got != "" {
			t.Fatalf("DetectRootModule(python unique package dir) = %q, want empty root", got)
		}
	})

	t.Run("python-without-manifest-is-empty", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "pkg_pypi_pycryptodome-3.23.0-448642030")
		if err := os.MkdirAll(filepath.Join(dir, "lib", "Crypto"), 0o755); err != nil {
			t.Fatalf("mkdir repo: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "setup.py"), []byte("from setuptools import setup\nsetup(name='pycryptodome')\n"), 0o600); err != nil {
			t.Fatalf("write setup.py: %v", err)
		}
		if got := DetectRootModule(dir, "python"); got != "" {
			t.Fatalf("DetectRootModule(python without pyproject name) = %q, want empty: the directory name is not a module", got)
		}
	})
}
