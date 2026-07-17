package dependencyguard_test

import (
	"bytes"
	"os/exec"
	"strings"
	"testing"
)

func TestProductionCodeDoesNotImportVaultModules(t *testing.T) {
	t.Parallel()

	cmd := exec.Command("go", "list", "-deps", "github.com/thelonelyghost/vault-proxy/cmd/...", "github.com/thelonelyghost/vault-proxy/internal/...")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list failed: %v\n%s", err, stderr.String())
	}

	for _, dep := range strings.Fields(string(out)) {
		if dep == "github.com/hashicorp/vault" || dep == "github.com/hashicorp/vault/api" || strings.HasPrefix(dep, "github.com/hashicorp/vault/") {
			t.Fatalf("forbidden Vault dependency found: %s", dep)
		}
	}
}
