package updater

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/aghalg"
	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/ioutil"
	"github.com/c2h5oh/datasize"
	"golang.org/x/mod/semver"
)

// TODO(a.garipov): Make configurable.
const versionCheckPeriod = 8 * time.Hour

// VersionInfo contains information about a new version.
type VersionInfo struct {
	NewVersion      string `json:"new_version,omitempty"`
	Announcement    string `json:"announcement,omitempty"`
	AnnouncementURL string `json:"announcement_url,omitempty"`
	// TODO(a.garipov): See if the frontend actually still cares about
	// nullability.
	CanAutoUpdate aghalg.NullBool `json:"can_autoupdate,omitempty"`
}

// maxVersionRespSize is the maximum length in bytes for version information
// response.
const maxVersionRespSize datasize.ByteSize = 8 * datasize.MB

// VersionInfo downloads the latest version information.  If forceRecheck is
// false and there are cached results, those results are returned.
func (u *Updater) VersionInfo(ctx context.Context, forceRecheck bool) (vi VersionInfo, err error) {
	u.mu.Lock()
	defer u.mu.Unlock()

	now := time.Now()
	recheckTime := u.prevCheckTime.Add(versionCheckPeriod)
	if !forceRecheck && now.Before(recheckTime) {
		u.logger.DebugContext(ctx, "version info recheck is not required yet")

		return u.prevCheckResult, u.prevCheckError
	}

	u.newVersion, u.packageURL, u.digest = "", "", ""
	u.prevCheckTime = time.Time{}
	vcu := DefaultVersionURL().String()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, vcu, nil)
	if err != nil {
		return VersionInfo{}, fmt.Errorf("constructing request to %s: %w", vcu, err)
	}

	u.logger.DebugContext(ctx, "requesting version data", "url", vcu)

	resp, err := u.client.Do(req)
	if err != nil {
		return VersionInfo{}, fmt.Errorf("sending http request to %s: %w", vcu, err)
	}
	defer func() { err = errors.WithDeferred(err, resp.Body.Close()) }()

	if resp.StatusCode != http.StatusOK {
		return VersionInfo{}, fmt.Errorf(
			"got status code %d, want %d",
			resp.StatusCode,
			http.StatusOK,
		)
	}

	r := ioutil.LimitReader(resp.Body, maxVersionRespSize.Bytes())

	// This use of ReadAll is safe, because we just limited the appropriate
	// ReadCloser.
	body, err := io.ReadAll(r)
	if err != nil {
		return VersionInfo{}, fmt.Errorf("reading response from %s: %w", vcu, err)
	}

	u.prevCheckTime = now
	u.prevCheckResult, u.prevCheckError = u.parseVersionResponse(ctx, body)

	return u.prevCheckResult, u.prevCheckError
}

const releases = "https://github.com/1nfeRiuM/AdGuardHome/releases"

var tagPattern = regexp.MustCompile(`^v([0-9]+\.[0-9]+\.[0-9]+)-perclient\.[0-9]+$`)
var digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

type release struct {
	Tag    string `json:"tag_name"`
	Draft  bool
	Assets []struct {
		Name, Digest string
		URL          string `json:"browser_download_url"`
	}
}

func (u *Updater) parseVersionResponse(_ context.Context, data []byte) (VersionInfo, error) {
	info := VersionInfo{NewVersion: u.version, CanAutoUpdate: aghalg.NBFalse}
	var list []release
	if err := json.Unmarshal(data, &list); err != nil {
		return info, err
	}
	if !tagPattern.MatchString(u.version) || !semver.IsValid(u.version) || u.goos != "linux" || (u.goarch != "amd64" && u.goarch != "arm64") {
		return info, nil
	}
	for _, r := range list {
		m := tagPattern.FindStringSubmatch(r.Tag)
		if r.Draft || m == nil || !semver.IsValid(r.Tag) || semver.Compare(r.Tag, info.NewVersion) <= 0 {
			continue
		}
		name := "AdGuardHome-perclient-" + m[1] + "-" + u.goos + "-" + u.goarch + ".tar.gz"
		url := releases + "/download/" + r.Tag + "/" + name
		for _, a := range r.Assets {
			if a.Name != name || a.URL != url || !digestPattern.MatchString(a.Digest) {
				continue
			}
			info = VersionInfo{NewVersion: r.Tag, Announcement: "AdGuard Home PerClient " + r.Tag, AnnouncementURL: releases + "/tag/" + r.Tag, CanAutoUpdate: aghalg.NBTrue}
			u.newVersion, u.packageURL, u.digest = r.Tag, url, a.Digest
			break
		}
	}
	return info, nil
}
