package updater

import (
	"context"
	"fmt"
	"github.com/AdguardTeam/AdGuardHome/internal/aghalg"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/golibs/osutil/executil"
	"github.com/stretchr/testify/require"
	"net/http"
	"strings"
	"testing"
)

func entry(tag, arch, digest string) string {
	name := "AdGuardHome-perclient-1.0.3-linux-" + arch + ".tar.gz"
	return fmt.Sprintf(`{"tag_name":%q,"prerelease":true,"assets":[{"name":%q,"browser_download_url":%q,"digest":%q}]}`, tag, name, releases+"/download/"+tag+"/"+name, digest)
}

func testUpdater() *Updater {
	return NewUpdater(&Config{Version: "v1.0.3-perclient.1", GOOS: "linux", GOARCH: "amd64", Client: http.DefaultClient, Logger: slogutil.NewDiscardLogger(), CommandConstructor: executil.SystemCommandConstructor{}})
}

func TestSelectRelease(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	good := entry("v1.0.3-perclient.10", "amd64", digest)
	invalid := []string{entry("v1.0.3-perclient.1", "amd64", digest), entry("v1.0.3-perclient.0", "amd64", digest), entry("v1.0.3-perclient.12", "arm64", digest), entry("v1.0.3-perclient.11", "amd64", ""), entry("v1.0.3", "amd64", digest), strings.Replace(good, "1nfeRiuM", "AdguardTeam", 1), strings.Replace(good, "prerelease", "draft", 1)}
	u := testUpdater()
	data := "[" + strings.Join(invalid, ",") + "]"
	info, err := u.parseVersionResponse(context.Background(), []byte(data))
	require.NoError(t, err)
	require.Equal(t, aghalg.NBFalse, info.CanAutoUpdate)
	require.Empty(t, u.NewVersion())
	data = "[" + good + "," + entry("v1.0.3-perclient.2", "amd64", digest) + "]"
	info, err = u.parseVersionResponse(context.Background(), []byte(data))
	require.NoError(t, err)
	require.Equal(t, "v1.0.3-perclient.10", info.NewVersion)
	require.Equal(t, aghalg.NBTrue, info.CanAutoUpdate)
}
