package updater

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestUpdate(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux archive")
	}
	for _, tc := range []string{"success", "checksum", "wrongVersion", "config", "failedRecheck"} {
		t.Run(tc, func(t *testing.T) {
			u := testUpdater()
			u.workDir = t.TempDir()
			u.execPath = filepath.Join(u.workDir, "AdGuardHome")
			u.confName = u.execPath + ".yaml"
			require.NoError(t, os.WriteFile(u.execPath, []byte("old"), 0755))
			require.NoError(t, os.WriteFile(u.confName, []byte("config"), 0600))
			tag := "v1.0.3-perclient.2"
			version := tag
			if tc == "wrongVersion" {
				version = "v1.0.3"
			}
			script := "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'AdGuard Home, version " + version + "'; exit 0; fi\n"
			if tc == "config" {
				script += "exit 1\n"
			}
			pkg := archive(t, exe, script)
			index := []byte("[" + entry(tag, "amd64", fmt.Sprintf("sha256:%x", sha256.Sum256(pkg))) + "]")
			if tc == "checksum" {
				pkg = append(pkg, 0)
			}
			calls := 0
			u.client.Transport = transport(func(req *http.Request) (*http.Response, error) {
				body := pkg
				if req.URL.String() == DefaultVersionURL().String() {
					calls++
					body = index
				} else {
					require.Equal(t, u.packageURL, req.URL.String())
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body))}, nil
			})
			ctx := context.Background()
			for range 2 {
				_, err := u.VersionInfo(ctx, false)
				require.NoError(t, err)
			}
			require.Equal(t, 1, calls)
			if tc == "failedRecheck" {
				index = []byte("{")
				_, err := u.VersionInfo(ctx, true)
				require.Error(t, err)
			}
			err := u.Update(ctx, false)
			if tc == "success" {
				require.NoError(t, err)
				require.FileExists(t, filepath.Join(u.workDir, "agh-backup", "AdGuardHome.yaml"))
				require.FileExists(t, filepath.Join(u.workDir, "agh-backup", "AdGuardHome"))
				require.Empty(t, u.NewVersion())
				require.NoError(t, u.RestoreExecutable())
				restored, readErr := os.ReadFile(u.execPath)
				require.NoError(t, readErr)
				require.Equal(t, "old", string(restored))
			} else {
				require.Error(t, err)
				got, e := os.ReadFile(u.execPath)
				require.NoError(t, e)
				require.Equal(t, "old", string(got))
			}
		})
	}
}
