package updater

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestLiveFork downloads and runs a real GitHub asset only on explicit opt-in.
// The destination is always a disposable directory, never the active service.
func TestLiveFork(t *testing.T) {
	if os.Getenv("AGH_TEST_LIVE_FORK") != "1" {
		t.Skip("opt in on Linux amd64")
	}
	u := testUpdater()
	u.version = "v1.0.3-perclient.0"
	u.workDir = t.TempDir()
	u.execPath = filepath.Join(u.workDir, "AdGuardHome")
	require.NoError(t, os.WriteFile(u.execPath, []byte("old"), 0755))
	info, err := u.VersionInfo(context.Background(), true)
	require.NoError(t, err)
	require.NotEmpty(t, u.NewVersion())
	t.Log(info.NewVersion)
	require.NoError(t, u.Update(context.Background(), true))
}
