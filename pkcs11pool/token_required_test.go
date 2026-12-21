package pkcs11pool

import (
	"os"
	"path/filepath"
	"testing"
)

// The token-required switch is what keeps a CI job that installed a token
// from passing by skipping every test in the module. Both of its answers
// matter: a developer with no token still gets skips, and a job that
// promised a token gets a failure if one is not there.
func TestAMissingTokenIsFatalOnlyWhereOneWasPromised(t *testing.T) {
	t.Setenv(requireTokenEnv, "")
	if mustHaveToken() {
		t.Errorf("an empty %s demanded a token, so a developer without one could not run the suite at all", requireTokenEnv)
	}

	t.Setenv(requireTokenEnv, "1")
	if !mustHaveToken() {
		t.Errorf("%s was set and the suite would still have skipped itself, which is the vacuous pass it exists to prevent", requireTokenEnv)
	}
}

// A module named in the environment is the module to use. If it cannot be
// used that is an error: falling back to whatever other token the machine
// carries would run the suite against one token and report it as another.
func TestANamedModuleIsNotQuietlyReplaced(t *testing.T) {
	present := filepath.Join(t.TempDir(), "libtoken.so")
	if err := os.WriteFile(present, []byte("not really a module"), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := chosenModule(present)
	if err != nil || got != present {
		t.Errorf("chosenModule(%q) = %q, %v; want the named module and no error", present, got, err)
	}

	got, err = chosenModule(filepath.Join(t.TempDir(), "absent.so"))
	if err == nil {
		t.Errorf("a module that is not there was accepted as %q, so the suite would have loaded some other token", got)
	}

	got, err = chosenModule("")
	if err != nil || got != "" {
		t.Errorf(`chosenModule("") = %q, %v; want no module and no error, so an unset variable still reaches the search`, got, err)
	}
}
