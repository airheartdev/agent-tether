// Command upgrade-cli runs the CLI upgrade pipeline (A5) in a git checkout:
// it verifies the vendor archive, publishes updated pins and fixtures atomically
// via same-directory temporary files and rename, rebuilds and checks the image,
// runs unit and conformance tests, and restores owned paths with git on failure.
// It assumes one developer or one CI job runs in its own git checkout; other
// local processes editing the same files concurrently are out of scope.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	tether "github.com/airheartdev/agent-tether"
)

var (
	// ownedPaths is the fixed list of checkout paths owned by upgrade-cli.
	ownedPaths  = []string{"images/sources.json", "profiles/claude.json", "profiles/claude-code.json", "profiles/codex.json", "profiles/codex-code.json", "profiles/fixtures"}
	imageIDRE   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	dnsHostRE   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
	digitsDotRE = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)
	printableRE = regexp.MustCompile(`^[\x21-\x7E]+$`)
)

const maxArchiveBytes = 512 << 20

const (
	// commandStopDelay is how long a cancelled command has to end by itself.
	commandStopDelay = 15 * time.Second
	// rollbackTimeout bounds the rollback, which outlives a cancelled run.
	rollbackTimeout = time.Minute
)

type sourceEntry struct {
	Version string `json:"version"`
	URL     string `json:"url"`
	SHA512  string `json:"sha512"`
	Member  string `json:"member"`
	Target  string `json:"target"`
	// SHA256 is the binary's own digest. Only desktop entries carry it: the
	// profile policies pin the Linux binaries.
	SHA256 string `json:"sha256,omitempty"`
}

type runFunc func(ctx context.Context, dir string, env []string, name string, args ...string) (string, error)

func execRun(ctx context.Context, dir string, env []string, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir, cmd.Env = dir, env
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	stopTreeOnCancel(cmd)
	cmd.WaitDelay = commandStopDelay
	err := cmd.Run()
	if ctx.Err() != nil {
		// Nothing the command started may write to the checkout once the
		// rollback begins.
		killTree(cmd)
	}
	if err != nil {
		return out.String(), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(errb.String()+out.String()))
	}
	return out.String(), nil
}

type options struct {
	profile, version, archiveURL, archiveSHA512, archiveFile, runtime, model string
	// The amd64 archive is pinned in the same run, so both architectures
	// always move to the new version together.
	archiveURLAMD64, archiveSHA512AMD64, archiveFileAMD64 string
	modelNeutral, pinOnly, skipConformance                bool
	// Desktop archives, by platform (the part after "@" in images/sources.json).
	desktopSHA512, desktopFile platformValues
}

// platformValues is a repeatable PLATFORM=VALUE flag.
type platformValues map[string]string

func (v platformValues) String() string { return "" }

func (v platformValues) Set(s string) error {
	platform, value, ok := strings.Cut(s, "=")
	if _, dup := v[platform]; !ok || platform == "" || value == "" || dup {
		return errors.New("require PLATFORM=VALUE, once for each platform")
	}
	v[platform] = value
	return nil
}

func parseOptions(args []string, usageOut io.Writer) (options, error) {
	o := options{desktopSHA512: platformValues{}, desktopFile: platformValues{}}
	fs := flag.NewFlagSet("upgrade-cli", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.profile, "profile", "", "Profile (claude or codex).")
	fs.StringVar(&o.version, "version", "", "Target CLI version.")
	fs.StringVar(&o.archiveURL, "archive-url", "", "Override credential-free https:// archive URL.")
	fs.StringVar(&o.archiveSHA512, "archive-sha512", "", "Expected base64 SHA-512 digest.")
	fs.StringVar(&o.archiveFile, "archive-file", "", "Local archive file instead of downloading.")
	fs.StringVar(&o.archiveURLAMD64, "archive-url-amd64", "", "Override credential-free https:// amd64 archive URL.")
	fs.StringVar(&o.archiveSHA512AMD64, "archive-sha512-amd64", "", "Expected base64 SHA-512 digest of the amd64 archive.")
	fs.StringVar(&o.archiveFileAMD64, "archive-file-amd64", "", "Local amd64 archive file instead of downloading.")
	fs.Var(o.desktopSHA512, "desktop-sha512", "PLATFORM=DIGEST: expected base64 SHA-512 digest of a desktop archive (for example darwin-arm64=...). Repeat for every desktop platform images/sources.json pins for the profile.")
	fs.Var(o.desktopFile, "desktop-file", "PLATFORM=PATH: local desktop archive file instead of downloading. Repeatable.")
	fs.StringVar(&o.runtime, "runtime", tether.DefaultProductionRuntime, "Container runtime: runsc (default gVisor) or runc (host kernel; recording passes -allow-runc).")
	fs.StringVar(&o.model, "model", "", "Model name to record.")
	fs.BoolVar(&o.modelNeutral, "model-neutral", false, "Opt into neutral model launch.")
	fs.BoolVar(&o.pinOnly, "pin-only", false, "Update pins only.")
	fs.BoolVar(&o.skipConformance, "skip-conformance", false, "Skip Docker conformance tests.")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) && usageOut != nil {
			fs.SetOutput(usageOut)
			fs.Usage()
		}
		return options{}, err
	}
	if fs.NArg() != 0 || (o.profile != "claude" && o.profile != "codex") || !tether.ValidVersion(o.version) || (o.runtime != "runc" && o.runtime != "runsc") {
		return options{}, errors.New("invalid flags: require valid --profile, --version, and --runtime")
	}
	if o.archiveURL == "" {
		o.archiveURL = fmt.Sprintf(map[string]string{"claude": "https://registry.npmjs.org/@anthropic-ai/claude-code-linux-arm64/-/claude-code-linux-arm64-%s.tgz", "codex": "https://registry.npmjs.org/@openai/codex/-/codex-%s-linux-arm64.tgz"}[o.profile], o.version)
	}
	if o.archiveURLAMD64 == "" {
		o.archiveURLAMD64 = fmt.Sprintf(map[string]string{"claude": "https://registry.npmjs.org/@anthropic-ai/claude-code-linux-x64/-/claude-code-linux-x64-%s.tgz", "codex": "https://registry.npmjs.org/@openai/codex/-/codex-%s-linux-x64.tgz"}[o.profile], o.version)
	}
	if err := errors.Join(validateArchiveURL(o.archiveURLAMD64), validateArchiveSHA512(o.archiveSHA512AMD64)); err != nil {
		return o, fmt.Errorf("amd64 archive (--archive-url-amd64, --archive-sha512-amd64): %w", err)
	}
	return o, errors.Join(validateArchiveURL(o.archiveURL), validateArchiveSHA512(o.archiveSHA512))
}

func validateArchiveURL(rawURL string) error {
	bad := errors.New("invalid --archive-url: require credential-free https:// URL with valid authority and non-root path")
	u, err := url.Parse(rawURL)
	if !strings.HasPrefix(rawURL, "https://") || !printableRE.MatchString(rawURL) || strings.ContainsAny(rawURL, "?#\\") || err != nil || u.Scheme != "https" || u.Host == "" || strings.HasSuffix(u.Host, ":") || u.User != nil || strings.Contains(u.Host, "@") || u.RawQuery != "" || u.Fragment != "" || !strings.HasPrefix(u.Path, "/") || u.Path == "/" {
		return bad
	}
	host, port := u.Hostname(), u.Port()
	if port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return bad
		}
	}
	addr, addrErr := netip.ParseAddr(host)
	isIPv6 := strings.HasPrefix(u.Host, "[")
	if host == "" || (isIPv6 && (addrErr != nil || !addr.Is6() || strings.Contains(host, "%"))) || (!isIPv6 && digitsDotRE.MatchString(host) && (addrErr != nil || !addr.Is4())) || (!isIPv6 && !digitsDotRE.MatchString(host) && (len(host) > 253 || !dnsHostRE.MatchString(host))) {
		return bad
	}
	return nil
}

func validateArchiveSHA512(b64 string) error {
	if d, err := base64.StdEncoding.Strict().DecodeString(b64); !printableRE.MatchString(b64) || err != nil || len(d) != sha512.Size || base64.StdEncoding.EncodeToString(d) != b64 {
		return errors.New("invalid --archive-sha512: must be a canonical 64-byte base64 SHA-512 digest")
	}
	return nil
}

func stripGitEnv(env []string) []string {
	return slices.DeleteFunc(slices.Clone(env), func(kv string) bool {
		k, _, ok := strings.Cut(kv, "=")
		return !ok || strings.HasPrefix(strings.ToUpper(k), "GIT_")
	})
}

func gitExec(ctx context.Context, repoDir string, args ...string) (string, int, error) {
	out, err := execRun(ctx, repoDir, stripGitEnv(os.Environ()), "git", append([]string{"-C", repoDir}, args...)...)
	if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
		return out, exitErr.ExitCode(), err
	}
	return out, 0, err
}

func verifySingleLinkFile(path string, fi os.FileInfo) error {
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink at %s", path)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("refusing non-regular file at %s", path)
	}
	nlink, err := fileLinkCount(path, fi)
	if err != nil {
		return fmt.Errorf("verify hard-link count for %s: %w", path, err)
	}
	if nlink != 1 {
		return fmt.Errorf("refusing hard-linked file at %s (nlink=%d)", path, nlink)
	}
	return nil
}

var writeFilePayload = func(f *os.File, data []byte) error {
	n, err := f.Write(data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return nil
}

func writeRegularFileNoHardLinks(path string, data []byte, perm os.FileMode) error {
	var (
		existed    bool
		origInfo   os.FileInfo
		targetPerm = perm
	)
	lfi, err := os.Lstat(path)
	if err == nil {
		if err := verifySingleLinkFile(path, lfi); err != nil {
			return err
		}
		existed = true
		origInfo = lfi
		targetPerm = lfi.Mode().Perm()
	} else if !os.IsNotExist(err) {
		return err
	}

	tmp, err := os.CreateTemp(filepath.Dir(path), ".tether-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	closed := false
	renamed := false
	defer func() {
		if !closed {
			_ = tmp.Close()
		}
		if !renamed {
			if err := os.Remove(tmpPath); err != nil {
				_ = os.Chmod(tmpPath, 0600)
				_ = os.Remove(tmpPath)
			}
		}
	}()

	if err := writeFilePayload(tmp, data); err != nil {
		return err
	}
	if err := tmp.Chmod(targetPerm); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	closed = true
	if err := tmp.Close(); err != nil {
		return err
	}

	curInfo, err := os.Lstat(path)
	if existed {
		if err != nil {
			if os.IsNotExist(err) {
				return fmt.Errorf("refusing changed or missing file at %s", path)
			}
			return err
		}
		if err := verifySingleLinkFile(path, curInfo); err != nil {
			return err
		}
		if !os.SameFile(origInfo, curInfo) {
			return fmt.Errorf("refusing changed or non-regular file at %s", path)
		}
	} else if err == nil {
		return fmt.Errorf("refusing changed or unexpected file at %s", path)
	} else if !os.IsNotExist(err) {
		return err
	}

	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	renamed = true
	return nil
}

func verifyRepo(ctx context.Context, repoDir, fixtureRel string) (string, error) {
	repoReal, err := filepath.EvalSymlinks(repoDir)
	if err != nil {
		return "", errors.New("CLI upgrade must run inside a git working tree with a valid HEAD commit")
	}
	repoReal, err = filepath.Abs(repoReal)
	if err != nil {
		return "", errors.New("CLI upgrade must run inside a git working tree with a valid HEAD commit")
	}
	revOut, _, revErr := gitExec(ctx, repoReal, "rev-parse", "--is-inside-work-tree", "--show-toplevel", "HEAD")
	lines := strings.Split(strings.TrimSpace(revOut), "\n")
	if revErr != nil || len(lines) != 3 || lines[0] != "true" {
		return "", errors.New("CLI upgrade must run inside a git working tree with a valid HEAD commit")
	}
	topReal, err := filepath.EvalSymlinks(lines[1])
	if err != nil {
		return "", fmt.Errorf("CLI upgrade must run at the git top-level (%s), not %s", lines[1], repoReal)
	}
	topReal, err = filepath.Abs(topReal)
	if err != nil {
		return "", fmt.Errorf("CLI upgrade must run at the git top-level (%s), not %s", lines[1], repoReal)
	}
	if topReal != repoReal {
		fiTop, errTop := os.Stat(topReal)
		fiRepo, errRepo := os.Stat(repoReal)
		if errTop != nil || errRepo != nil || !os.SameFile(fiTop, fiRepo) {
			return "", fmt.Errorf("CLI upgrade must run at the git top-level (%s), not %s", topReal, repoReal)
		}
		repoReal = topReal
	}
	if st, _, err := gitExec(ctx, repoReal, append([]string{"status", "--porcelain=v1", "-z", "--untracked-files=all", "--"}, ownedPaths...)...); err != nil || len(st) != 0 {
		return "", fmt.Errorf("owned git paths must be clean before running CLI upgrade: %v", err)
	}
	if out, code, err := gitExec(ctx, repoReal, append(append([]string{"check-ignore", "--"}, ownedPaths...), fixtureRel)...); code == 0 || (err != nil && code != 1) {
		return "", fmt.Errorf("owned upgrade path is gitignored (%s): %v", strings.TrimSpace(out), err)
	}
	for _, rel := range append(slices.Clone(ownedPaths), fixtureRel) {
		parts := strings.Split(rel, "/")
		for cur, i := repoReal, 0; i < len(parts); i++ {
			cur = filepath.Join(cur, parts[i])
			fi, err := os.Lstat(cur)
			if os.IsNotExist(err) {
				break
			}
			if err != nil || fi.Mode()&os.ModeSymlink != 0 {
				return "", fmt.Errorf("refusing symlink at %s: %v", cur, err)
			}
			isLast := i == len(parts)-1
			if !isLast {
				if !fi.IsDir() {
					return "", fmt.Errorf("refusing non-directory ancestor at %s", cur)
				}
				continue
			}
			if rel == "profiles/fixtures" {
				if !fi.IsDir() {
					return "", fmt.Errorf("refusing non-directory owned path at %s", cur)
				}
				continue
			}
			if err := verifySingleLinkFile(cur, fi); err != nil {
				return "", err
			}
		}
	}
	return repoReal, nil
}

func restoreOwnedPaths(ctx context.Context, repoReal string) error {
	var tracked []string
	for _, p := range ownedPaths {
		if _, code, err := gitExec(ctx, repoReal, "cat-file", "-e", "HEAD:"+p); err == nil && code == 0 {
			tracked = append(tracked, p)
		}
	}
	var err1 error
	if len(tracked) > 0 {
		_, _, err1 = gitExec(ctx, repoReal, append([]string{"restore", "--source=HEAD", "--staged", "--worktree", "--"}, tracked...)...)
	}
	_, _, err2 := gitExec(ctx, repoReal, append([]string{"clean", "-fd", "--"}, ownedPaths...)...)
	return errors.Join(err1, err2)
}

func downloadArchive(ctx context.Context, client *http.Client, rawURL, dstPath string) error {
	c := http.Client{Timeout: 5 * time.Minute}
	if client != nil {
		c = *client
	}
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 || req.URL.Scheme != "https" || req.URL.User != nil {
			return errors.New("refusing unsafe redirect during https archive download")
		}
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return errors.New("invalid archive download request")
	}
	resp, err := c.Do(req)
	if err != nil {
		if uerr, ok := errors.AsType[*url.Error](err); ok && uerr.Err != nil {
			err = uerr.Err
		}
		return fmt.Errorf("download vendor archive: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxArchiveBytes+1))
	if resp.StatusCode != http.StatusOK || err != nil || len(data) > maxArchiveBytes {
		return fmt.Errorf("download vendor archive (HTTP %d): %v", resp.StatusCode, err)
	}
	return writeRegularFileNoHardLinks(dstPath, data, 0600)
}

// readArchive reads an archive of at most limit bytes.
func readArchive(archivePath string, limit int64) ([]byte, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	tooLarge := fmt.Errorf("archive %s is larger than %d bytes", archivePath, limit)
	if fi, err := f.Stat(); err != nil {
		return nil, err
	} else if fi.Size() > limit {
		return nil, tooLarge
	}
	// A file that grows, or has no size, is still read only up to the limit.
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, tooLarge
	}
	return raw, nil
}

func verifyArchiveAndHashMember(archivePath, expectedSHA512, member string) (string, error) {
	raw, err := readArchive(archivePath, maxArchiveBytes)
	if err != nil || member == "" || strings.HasPrefix(member, "/") || strings.Contains(member, "..") {
		return "", fmt.Errorf("read archive or invalid member %q: %v", member, err)
	}
	if sum := sha512.Sum512(raw); base64.StdEncoding.EncodeToString(sum[:]) != expectedSHA512 {
		return "", errors.New("archive SHA-512 mismatch")
	}
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return "", err
	}
	defer gz.Close()
	want, tr, binSHA256 := strings.TrimPrefix(path.Clean(strings.ReplaceAll(member, "\\", "/")), "./"), tar.NewReader(gz), ""
	for hdr, err := tr.Next(); !errors.Is(err, io.EOF); hdr, err = tr.Next() {
		if err != nil {
			return "", err
		}
		if strings.TrimPrefix(path.Clean(strings.ReplaceAll(hdr.Name, "\\", "/")), "./") == want {
			b, err := io.ReadAll(io.LimitReader(tr, maxArchiveBytes+1))
			if binSHA256 != "" || hdr.Typeflag != tar.TypeReg || err != nil || len(b) > maxArchiveBytes {
				return "", fmt.Errorf("invalid or duplicate archive member %s: %v", member, err)
			}
			binSHA256 = fmt.Sprintf("%x", sha256.Sum256(b))
		}
	}
	if len(binSHA256) != 64 {
		return "", fmt.Errorf("archive member %s not found", member)
	}
	return binSHA256, nil
}

// desktopPlatforms returns the platforms, other than the Linux ones the images
// use, that images/sources.json pins for the profile.
func desktopPlatforms(sources map[string]sourceEntry, profile string) []string {
	var platforms []string
	for key := range sources {
		if platform, ok := strings.CutPrefix(key, profile+"@"); ok && platform != "amd64" {
			platforms = append(platforms, platform)
		}
	}
	slices.Sort(platforms)
	return platforms
}

// checkDesktopFlags requires a digest for every desktop entry of the profile.
// The desktop CI job runs those binaries against the new fixture, so none may
// stay behind at the old version.
func checkDesktopFlags(o options, sources map[string]sourceEntry) error {
	platforms := desktopPlatforms(sources, o.profile)
	for _, given := range []platformValues{o.desktopSHA512, o.desktopFile} {
		for platform := range given {
			if !slices.Contains(platforms, platform) {
				return fmt.Errorf("images/sources.json has no %s@%s entry (desktop platforms: %v)", o.profile, platform, platforms)
			}
		}
	}
	for _, platform := range platforms {
		if err := validateArchiveSHA512(o.desktopSHA512[platform]); err != nil {
			return fmt.Errorf("images/sources.json pins %s@%s, so --desktop-sha512 %s=<digest> is required: %w", o.profile, platform, platform, err)
		}
	}
	return nil
}

// pinDesktopArchives moves every desktop entry of the profile to the new
// version.
func pinDesktopArchives(ctx context.Context, o options, sources map[string]sourceEntry, workDir string, httpClient *http.Client) error {
	for _, platform := range desktopPlatforms(sources, o.profile) {
		key := o.profile + "@" + platform
		entry := sources[key]
		if entry.Version == "" || !strings.Contains(entry.URL, entry.Version) {
			return fmt.Errorf("%s: the pinned URL does not name the pinned version %q", key, entry.Version)
		}
		entry.URL = strings.ReplaceAll(entry.URL, entry.Version, o.version)
		if err := validateArchiveURL(entry.URL); err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		archive := o.desktopFile[platform]
		if archive == "" {
			archive = filepath.Join(workDir, "archive-"+platform+".tgz")
			if err := downloadArchive(ctx, httpClient, entry.URL, archive); err != nil {
				return fmt.Errorf("%s: %w", key, err)
			}
		}
		binSHA256, err := verifyArchiveAndHashMember(archive, o.desktopSHA512[platform], entry.Member)
		if err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		entry.Version, entry.SHA512, entry.SHA256 = o.version, o.desktopSHA512[platform], binSHA256
		sources[key] = entry
	}
	return nil
}

// repinCodePolicy moves a code-mode policy to the version its base profile
// moves to: both images are built from the same archive. It keeps the set of
// architectures the policy already pins.
func repinCodePolicy(raw []byte, id, version string, digests map[string]string) ([]byte, error) {
	var pol tether.Policy
	var obj map[string]any
	if err := errors.Join(tether.StrictDecode(raw, &pol), json.Unmarshal(raw, &obj)); err != nil {
		return nil, err
	}
	if pol.ID != id {
		return nil, fmt.Errorf("profile %s missing or mismatched", id)
	}
	obj["version"], obj["sha256"] = version, digests["arm64"]
	if len(pol.SHA256ByArch) > 0 {
		byArch := map[string]any{}
		for arch := range pol.SHA256ByArch {
			if digests[arch] == "" {
				return nil, fmt.Errorf("profile %s pins %s, which this pipeline has no archive for", id, arch)
			}
			byArch[arch] = digests[arch]
		}
		obj["sha256_by_arch"] = byArch
	}
	out, err := encodeJSON(obj)
	return out, errors.Join(err, tether.StrictDecode(out, &pol))
}

func mergeEnv(set map[string]string, unset ...string) []string {
	out := slices.DeleteFunc(os.Environ(), func(kv string) bool {
		k, _, _ := strings.Cut(kv, "=")
		return slices.Contains(unset, k) || set[k] != ""
	})
	for k, v := range set {
		out = append(out, k+"="+v)
	}
	return out
}

func encodeJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	err := enc.Encode(v)
	return buf.Bytes(), err
}

func runCLI(ctx context.Context, args []string, repoDir string, run runFunc, httpClient *http.Client, out io.Writer) (retErr error) {
	if run == nil {
		run = execRun
	}
	o, err := parseOptions(args, out)
	if err != nil {
		return err
	}
	fixtureRel := fmt.Sprintf("profiles/fixtures/%s-%s.json", o.profile, o.version)
	repoReal, err := verifyRepo(ctx, repoDir, fixtureRel)
	if err != nil {
		return err
	}
	policyPath, sourcesPath, fixturePath := filepath.Join(repoReal, "profiles", o.profile+".json"), filepath.Join(repoReal, "images", "sources.json"), filepath.Join(repoReal, fixtureRel)
	codeID := o.profile + "-code"
	codePolicyPath := filepath.Join(repoReal, "profiles", codeID+".json")
	origPolicy, err1 := os.ReadFile(policyPath)
	origSources, err2 := os.ReadFile(sourcesPath)
	origCodePolicy, err3 := os.ReadFile(codePolicyPath)
	var pol tether.Policy
	var sources map[string]sourceEntry
	var polObj map[string]any
	if err := errors.Join(err1, err2, err3, tether.StrictDecode(origPolicy, &pol), tether.StrictDecode(origSources, &sources), json.Unmarshal(origPolicy, &polObj)); err != nil {
		return err
	}
	srcEntry, ok := sources[o.profile]
	if !ok || pol.ID != o.profile {
		return fmt.Errorf("profile %s missing or mismatched", o.profile)
	}
	if err := checkDesktopFlags(o, sources); err != nil {
		return err
	}
	workDir, err := os.MkdirTemp("", "agent-tether-upgrade-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(workDir)
	workDir, err = filepath.EvalSymlinks(workDir)
	if err != nil {
		return err
	}
	archivePath := o.archiveFile
	if archivePath == "" {
		archivePath = filepath.Join(workDir, "archive.tgz")
		if err := downloadArchive(ctx, httpClient, o.archiveURL, archivePath); err != nil {
			return err
		}
	}
	binSHA256, err := verifyArchiveAndHashMember(archivePath, o.archiveSHA512, srcEntry.Member)
	if err != nil {
		return err
	}
	// Both architectures are pinned at the new version in one run, so neither
	// can ship a stale binary under it.
	amd64Key := o.profile + "@amd64"
	amd64Entry, ok := sources[amd64Key]
	if !ok {
		return fmt.Errorf("images/sources.json has no %q entry naming the amd64 archive member", amd64Key)
	}
	amd64Path := o.archiveFileAMD64
	if amd64Path == "" {
		amd64Path = filepath.Join(workDir, "archive-amd64.tgz")
		if err := downloadArchive(ctx, httpClient, o.archiveURLAMD64, amd64Path); err != nil {
			return fmt.Errorf("amd64: %w", err)
		}
	}
	amd64SHA256, err := verifyArchiveAndHashMember(amd64Path, o.archiveSHA512AMD64, amd64Entry.Member)
	if err != nil {
		return fmt.Errorf("amd64: %w", err)
	}
	polObj["version"], polObj["sha256"] = o.version, binSHA256
	polObj["sha256_by_arch"] = map[string]any{"arm64": binSHA256, "amd64": amd64SHA256}
	srcEntry.Version, srcEntry.URL, srcEntry.SHA512 = o.version, o.archiveURL, o.archiveSHA512
	sources[o.profile] = srcEntry
	amd64Entry.Version, amd64Entry.URL, amd64Entry.SHA512 = o.version, o.archiveURLAMD64, o.archiveSHA512AMD64
	sources[amd64Key] = amd64Entry
	if err := pinDesktopArchives(ctx, o, sources, workDir, httpClient); err != nil {
		return err
	}
	newPolicyBytes, err1 := encodeJSON(polObj)
	newSourcesBytes, err2 := encodeJSON(sources)
	newCodePolicyBytes, err3 := repinCodePolicy(origCodePolicy, codeID, o.version, map[string]string{"arm64": binSHA256, "amd64": amd64SHA256})
	if err := errors.Join(err1, err2, err3, tether.StrictDecode(newPolicyBytes, &pol)); err != nil {
		return err
	}
	defer func() {
		if retErr != nil {
			// A cancelled run still has to be rolled back.
			rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
			defer cancel()
			retErr = errors.Join(retErr, restoreOwnedPaths(rollbackCtx, repoReal))
		}
	}()
	if err := writeRegularFileNoHardLinks(policyPath, newPolicyBytes, 0644); err != nil {
		return err
	}
	if err := writeRegularFileNoHardLinks(codePolicyPath, newCodePolicyBytes, 0644); err != nil {
		return err
	}
	if err := writeRegularFileNoHardLinks(sourcesPath, newSourcesBytes, 0644); err != nil {
		return err
	}
	if o.pinOnly {
		return nil
	}
	// The image has to run on this Docker host, so it is built from the archive
	// of the host's architecture, found by the rule the build scripts use.
	archOut, err := run(ctx, repoReal, os.Environ(), "bash", "-c", `source "$1" && detect_arch`, "detect-arch", filepath.Join(repoReal, "scripts", "common.sh"))
	if err != nil {
		return fmt.Errorf("detect the Docker host architecture: %w", err)
	}
	arch := strings.TrimSpace(archOut)
	buildArchive, ok := map[string]string{"arm64": archivePath, "amd64": amd64Path}[arch]
	if !ok {
		return fmt.Errorf("unsupported Docker host architecture %q: require arm64 or amd64", arch)
	}
	buildOut, err := run(ctx, repoReal, os.Environ(), "bash", filepath.Join(repoReal, "images", "build.sh"), o.profile, "", arch, "--archive-file", buildArchive)
	image := strings.TrimSpace(buildOut)
	if err != nil || !imageIDRE.MatchString(image) {
		return fmt.Errorf("build image (%q): %w", image, err)
	}
	if _, err := run(ctx, repoReal, os.Environ(), "bash", filepath.Join(repoReal, "images", "check.sh"), image); err != nil {
		return err
	}
	defModel := tether.DefaultRecordModel(pol.CodecName())
	if defModel == "" {
		return fmt.Errorf("no default recording model for %s", o.profile)
	}
	models, neutrals, sessions := []string{defModel}, []bool{false}, []string{filepath.Join(workDir, "session-default.json")}
	if m := o.model; (m != "" && m != defModel) || o.modelNeutral {
		if m == "" {
			m = defModel
		}
		models, neutrals, sessions = append(models, m), append(neutrals, o.modelNeutral), append(sessions, filepath.Join(workDir, "session-alternate.json"))
	}
	if err := os.MkdirAll(filepath.Dir(fixturePath), 0755); err != nil {
		return err
	}
	for i, m := range models {
		recArgs := []string{"run", "./cmd/agent-tether", "record", "--profile", o.profile, "--image", image, "--runtime", o.runtime, "--out", fixturePath, "--model", m, "--save-session", sessions[i]}
		if o.runtime == "runc" {
			recArgs = append(recArgs, "--allow-runc")
		}
		if neutrals[i] {
			recArgs = append(recArgs, "--model-neutral")
		}
		if i > 0 {
			recArgs = append(recArgs, "--verify-session", sessions[0])
		}
		if _, err := run(ctx, repoReal, os.Environ(), "go", recArgs...); err != nil {
			return err
		}
	}
	if _, err := run(ctx, repoReal, os.Environ(), "make", "test"); err != nil || o.skipConformance {
		return err
	}
	for i, m := range models {
		set := map[string]string{"TETHER_RUNTIME": o.runtime, "TETHER_IMAGE_" + o.profile: image, "TETHER_TEST_IMAGE": image, "TETHER_MODEL": m, "TETHER_MODEL_" + o.profile: m}
		unset := []string{"TETHER_MODEL_NEUTRAL", "TETHER_MODEL_NEUTRAL_" + o.profile}
		if neutrals[i] {
			set[unset[0]], set[unset[1]], unset = "1", "1", nil
		}
		if _, err := run(ctx, repoReal, mergeEnv(set, unset...), "go", "test", "-race", "-count=1", "-timeout", "180s", "-run", fmt.Sprintf("^TestProfile(Turns|Thinking)/%s$", o.profile), "."); err != nil {
			return err
		}
	}
	if out != nil {
		fmt.Fprintf(out, "Upgrade pipeline complete for %s %s.\n", o.profile, o.version)
	}
	return nil
}

func main() {
	// An interrupted run is cancelled, not killed, so that it rolls back.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err := runCLI(ctx, os.Args[1:], ".", execRun, nil, os.Stdout)
	if errors.Is(err, flag.ErrHelp) {
		os.Exit(2)
	} else if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
}
