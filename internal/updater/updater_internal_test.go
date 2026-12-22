package updater

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

const exe = "AdGuardHome-perclient-linux-amd64/AdGuardHome"

func archive(t *testing.T, name, content string) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tr := tar.NewWriter(gz)
	require.NoError(t, tr.WriteHeader(&tar.Header{Name: name, Mode: 0755, Size: int64(len(content))}))
	_, err := tr.Write([]byte(content))
	require.NoError(t, err)
	require.NoError(t, tr.Close())
	require.NoError(t, gz.Close())
	return b.Bytes()
}

func TestArchive(t *testing.T) {
	u := testUpdater()
	u.updateExeName = filepath.Join(t.TempDir(), "AdGuardHome")
	for _, name := range []string{"../AdGuardHome", "AdGuardHome/AdGuardHome", "AdGuardHome-perclient-linux-arm64/AdGuardHome"} {
		require.Error(t, u.extract(archive(t, name, "bad")))
	}
	require.NoError(t, u.extract(archive(t, exe, "ok")))
}
