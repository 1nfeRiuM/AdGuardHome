// Package updater provides an updater for AdGuardHome.
package updater

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/aghos"
	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/ioutil"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/golibs/netutil/urlutil"
	"github.com/AdguardTeam/golibs/osutil/executil"
)

// Updater is the AdGuard Home updater.
type Updater struct {
	client *http.Client
	logger *slog.Logger

	cmdCons executil.CommandConstructor

	version string
	goarch  string
	goos    string

	workDir  string
	confName string
	execPath string

	// mu protects all fields below.
	mu *sync.RWMutex

	updateDir     string
	updateExeName string

	newVersion string
	packageURL string
	digest     string

	// Cached fields to prevent too many API requests.
	prevCheckError  error
	prevCheckTime   time.Time
	prevCheckResult VersionInfo
}

// DefaultVersionURL returns the default URL for the version announcement.
func DefaultVersionURL() *url.URL {
	return &url.URL{
		Scheme:   urlutil.SchemeHTTPS,
		Host:     "api.github.com",
		RawQuery: "per_page=100",
		Path:     "/repos/1nfeRiuM/AdGuardHome/releases",
	}
}

// Config is the AdGuard Home updater configuration.
type Config struct {
	// Client is used to perform HTTP requests.  It must not be nil.
	Client *http.Client

	// Logger is used for logging the update process.  It must not be nil.
	Logger *slog.Logger

	// CommandConstructor is used to run external commands.  It must not be nil.
	CommandConstructor executil.CommandConstructor

	// Version is the current AdGuard Home version.  It must not be empty.
	Version string

	// GOARCH is the current CPU architecture.  It must not be empty and must be
	// one of the supported architectures.
	GOARCH string

	// GOOS is the current operating system.  It must not be empty and must be
	// one of the supported OSs.
	GOOS string

	// ConfName is the name of the current configuration file.  It must not be
	// empty.
	ConfName string

	// WorkDir is the working directory that is used for temporary files.  It
	// must not be empty.
	WorkDir string

	// ExecPath is path to the executable file.  It must not be empty.
	ExecPath string
}

// NewUpdater creates a new Updater.  conf must not be nil.
func NewUpdater(conf *Config) *Updater {
	client := *conf.Client
	if client.Timeout == 0 {
		client.Timeout = 2 * time.Minute
	}
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > 3 || via[0].URL.Host != "github.com" || req.URL.Scheme != "https" || req.URL.Host != "release-assets.githubusercontent.com" || req.URL.User != nil {
			return fmt.Errorf("unexpected GitHub redirect")
		}
		return nil
	}
	return &Updater{
		client: &client,
		logger: conf.Logger,

		cmdCons: conf.CommandConstructor,

		version: conf.Version,
		goarch:  conf.GOARCH,
		goos:    conf.GOOS,

		confName: conf.ConfName,
		workDir:  conf.WorkDir,
		execPath: conf.ExecPath,

		mu: &sync.RWMutex{},
	}
}

// Update performs the auto-update.  It returns an error if the update fails.
// If firstRun is true, it assumes the configuration file doesn't exist.
func (u *Updater) Update(ctx context.Context, firstRun bool) (err error) {
	u.mu.Lock()
	defer u.mu.Unlock()

	u.logger.InfoContext(ctx, "starting update", "first_run", firstRun)
	defer func() {
		u.logUpdateResult(ctx, err)
	}()

	if u.newVersion == "" || u.digest == "" {
		return fmt.Errorf("no compatible release")
	}
	u.updateDir, err = os.MkdirTemp(filepath.Dir(u.execPath), ".agh-update-*")
	if err != nil {
		return err
	}
	defer u.clean(ctx)
	u.updateExeName = filepath.Join(u.updateDir, "AdGuardHome")
	if err = u.downloadPackageFile(ctx); err != nil {
		return err
	}
	var output bytes.Buffer
	err = executil.Run(ctx, u.cmdCons, &executil.CommandConfig{Path: u.updateExeName, Args: []string{"--version"}, Stdout: &output})
	if err != nil || strings.TrimSpace(output.String()) != "AdGuard Home, version "+u.newVersion {
		return fmt.Errorf("unexpected PerClient binary version")
	}
	if !firstRun {
		err = u.check(ctx)
		if err != nil {
			return fmt.Errorf("checking config: %w", err)
		}
	}

	backup := filepath.Join(u.workDir, "agh-backup")
	if err = os.MkdirAll(backup, 0700); err != nil {
		return err
	}
	if !firstRun {
		if err = backupFile(u.confName, filepath.Join(backup, "AdGuardHome.yaml"), 0600); err != nil {
			return err
		}
	}
	if err = backupFile(u.execPath, filepath.Join(backup, filepath.Base(u.execPath)), 0755); err != nil {
		return err
	}
	// Staging alongside the executable allows atomic replacement on Linux.
	if err = os.Rename(u.updateExeName, u.execPath); err != nil {
		return err
	}
	u.newVersion, u.packageURL, u.digest = "", "", ""
	u.prevCheckTime = time.Time{}
	return nil
}

// RestoreExecutable atomically restores the previous executable after exec fails.
// The replacement process has not run, so the configuration is unchanged.
func (u *Updater) RestoreExecutable() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	return backupFile(filepath.Join(u.workDir, "agh-backup", filepath.Base(u.execPath)), u.execPath, 0755)
}

func backupFile(src, dst string, mode fs.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(dst), ".backup-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Close(); err != nil {
		return err
	}
	if err = copyFile(src, f.Name(), mode); err != nil {
		return err
	}
	if err = os.Chmod(f.Name(), mode); err != nil {
		return err
	}
	return os.Rename(f.Name(), dst)
}

// logUpdateResult logs the result of the update operation.
func (u *Updater) logUpdateResult(ctx context.Context, err error) {
	if err != nil {
		u.logger.ErrorContext(ctx, "update failed", slogutil.KeyError, err)

		return
	}

	u.logger.InfoContext(ctx, "update finished")
}

// NewVersion returns the available new version.
func (u *Updater) NewVersion() (nv string) {
	u.mu.RLock()
	defer u.mu.RUnlock()

	return u.newVersion
}

// check returns an error if the configuration file couldn't be used with the
// version of AdGuard Home just downloaded.
func (u *Updater) check(ctx context.Context) (err error) {
	u.logger.InfoContext(ctx, "checking configuration")

	err = copyFile(u.confName, filepath.Join(u.updateDir, "AdGuardHome.yaml"), aghos.DefaultPermFile)
	if err != nil {
		return fmt.Errorf("copyFile() failed: %w", err)
	}

	const format = "executing configuration check command: %w %d:\n" +
		"below is the output of configuration check:\n" +
		"%s" +
		"end of the output"

	var (
		args = []string{"--check-config", "-w", u.updateDir, "-c", filepath.Join(u.updateDir, "AdGuardHome.yaml")}
		buf  bytes.Buffer
	)

	u.logger.DebugContext(ctx, "executing", "cmd", u.updateExeName, "args", args)

	err = executil.Run(
		ctx,
		u.cmdCons,
		&executil.CommandConfig{
			Path:   u.updateExeName,
			Args:   args,
			Stdout: &buf,
			Stderr: &buf,
		},
	)
	if err != nil {
		code, _ := executil.ExitCodeFromError(err)

		return fmt.Errorf(format, err, code, buf.Bytes())
	}

	return nil
}

func (u *Updater) clean(ctx context.Context) {
	err := os.RemoveAll(u.updateDir)
	if err != nil {
		u.logger.WarnContext(ctx, "removing update dir", slogutil.KeyError, err)
	}
}

// MaxPackageFileSize is a maximum package file length in bytes.  The largest
// package whose size is limited by this constant currently has the size of
// approximately 9 MiB.
const MaxPackageFileSize = 32 * 1024 * 1024

// Download package file and save it to disk
func (u *Updater) downloadPackageFile(ctx context.Context) (err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.packageURL, nil)
	if err != nil {
		return fmt.Errorf("constructing package request: %w", err)
	}

	resp, err := u.client.Do(req)
	if err != nil {
		return fmt.Errorf("requesting package: %w", err)
	}
	defer func() { err = errors.WithDeferred(err, resp.Body.Close()) }()

	r := ioutil.LimitReader(resp.Body, MaxPackageFileSize)

	u.logger.InfoContext(ctx, "reading http body")

	// This use of ReadAll is now safe, because we limited body's Reader.
	body, err := io.ReadAll(r)
	if err != nil {
		return fmt.Errorf("io.ReadAll() failed: %w", err)
	}

	if resp.StatusCode != http.StatusOK || fmt.Sprintf("sha256:%x", sha256.Sum256(body)) != u.digest {
		return fmt.Errorf("invalid release download or SHA-256")
	}
	return u.extract(body)
}

func (u *Updater) extract(body []byte) error {
	gz, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(io.LimitReader(gz, 128<<20))
	root := "AdGuardHome-perclient-" + u.goos + "-" + u.goarch + "/"
	found := false
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return e
		}
		if h.Name == root && h.Typeflag == tar.TypeDir {
			continue
		}
		if h.Typeflag != tar.TypeReg {
			return fmt.Errorf("unexpected archive link or directory")
		}
		switch h.Name {
		case root + "README-perclient.ru.md", root + "LICENSE.txt":
			continue
		case root + "AdGuardHome":
			if found || h.Size <= 0 || h.Size > 96<<20 {
				return fmt.Errorf("invalid executable")
			}
			found = true
			f, e := os.OpenFile(u.updateExeName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0755)
			if e != nil {
				return e
			}
			_, e = io.CopyN(f, tr, h.Size)
			if ce := f.Close(); e != nil {
				return e
			} else if ce != nil {
				return ce
			}
		default:
			return fmt.Errorf("unexpected archive member %q", h.Name)
		}
	}
	if !found {
		return fmt.Errorf("missing AdGuardHome")
	}
	return nil
}

func copyFile(src, dst string, perm fs.FileMode) (err error) {
	d, err := os.ReadFile(src)
	if err != nil {
		// Don't wrap the error, since it's informative enough as is.
		return err
	}

	err = os.WriteFile(dst, d, perm)
	if err != nil {
		// Don't wrap the error, since it's informative enough as is.
		return err
	}

	return nil
}
