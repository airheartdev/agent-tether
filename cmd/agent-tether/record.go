// Fixture recording writes output files directly in place and assumes one
// developer or one CI job runs in its own git checkout; other local processes
// editing the same files concurrently are out of scope.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	tether "github.com/airheartdev/agent-tether"
)

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	if strings.TrimSpace(v) == "" {
		return tether.ErrConfig
	}
	*s = append(*s, v)
	return nil
}

func loadRecordRegistry(profilesDir, profile string) (*tether.Registry, tether.Policy, error) {
	if profilesDir != "" {
		var dirReg tether.Registry
		if err := dirReg.RegisterDir(profilesDir); err != nil {
			return nil, tether.Policy{}, err
		}
		// A profile the directory declares is the directory's, whatever
		// architectures it pins. Its metadata is read under any pinned
		// architecture: the one it runs on is the Docker daemon's, resolved
		// later, and need not be this machine's.
		if slices.Contains(dirReg.IDs(), profile) {
			var loadErr error
			for _, arch := range []string{runtime.GOARCH, "arm64", "amd64"} {
				p, _, err := dirReg.LoadForArch(profile, arch)
				if err == nil {
					return &dirReg, p, nil
				}
				loadErr = err
			}
			return nil, tether.Policy{}, loadErr
		}
	}
	reg := tether.NewRegistry()
	p, _, err := reg.Load(profile)
	if err != nil {
		return nil, tether.Policy{}, err
	}
	return reg, p, nil
}

func mergeBaseStringField(name, a, b string) (string, error) {
	if a != "" && b != "" && a != b {
		return "", fmt.Errorf("base fixture conflict on %s between --fixtures-dir and destination: %w", name, tether.ErrConfig)
	}
	if a != "" {
		return a, nil
	}
	return b, nil
}

func mergeBasePatternPair(name, patA, repA, patB, repB string) (string, string, error) {
	if patA != "" && patB != "" {
		if patA != patB || repA != repB {
			return "", "", fmt.Errorf("base fixture conflict on %s between --fixtures-dir and destination: %w", name, tether.ErrConfig)
		}
		return patA, repA, nil
	}
	if patA != "" {
		if repB != "" && repB != repA {
			return "", "", fmt.Errorf("base fixture conflict on %s between --fixtures-dir and destination: %w", name, tether.ErrConfig)
		}
		return patA, repA, nil
	}
	if patB != "" {
		if repA != "" && repA != repB {
			return "", "", fmt.Errorf("base fixture conflict on %s between --fixtures-dir and destination: %w", name, tether.ErrConfig)
		}
		return patB, repB, nil
	}
	if repA != "" && repB != "" && repA != repB {
		return "", "", fmt.Errorf("base fixture conflict on %s between --fixtures-dir and destination: %w", name, tether.ErrConfig)
	}
	if repA != "" {
		return "", repA, nil
	}
	return "", repB, nil
}

func mergeRecordBaseFixtures(dirFix, destFix tether.Fixture) (tether.Fixture, error) {
	if dirFix.Profile != destFix.Profile || dirFix.Version != destFix.Version {
		return tether.Fixture{}, fmt.Errorf("base fixture identity mismatch (%s@%s vs %s@%s): %w", dirFix.Profile, dirFix.Version, destFix.Profile, destFix.Version, tether.ErrConfig)
	}
	merged := tether.Fixture{Profile: dirFix.Profile, Version: dirFix.Version}
	var err error
	if merged.Codec, err = mergeBaseStringField("codec", dirFix.Codec, destFix.Codec); err != nil {
		return tether.Fixture{}, err
	}
	if dirFix.SkillsHash != "" && destFix.SkillsHash != "" && dirFix.WireModel != destFix.WireModel {
		return tether.Fixture{}, fmt.Errorf("base fixture conflict on wire_model between --fixtures-dir and destination: %w", tether.ErrConfig)
	}
	if merged.WireModel, err = mergeBaseStringField("wire_model", dirFix.WireModel, destFix.WireModel); err != nil {
		return tether.Fixture{}, err
	}
	if merged.BillingPattern, err = mergeBaseStringField("billing_pattern", dirFix.BillingPattern, destFix.BillingPattern); err != nil {
		return tether.Fixture{}, err
	}
	if merged.SDKIdentity, err = mergeBaseStringField("sdk_identity", dirFix.SDKIdentity, destFix.SDKIdentity); err != nil {
		return tether.Fixture{}, err
	}
	if merged.KernelPattern, merged.KernelReplacement, err = mergeBasePatternPair("kernel_pattern", dirFix.KernelPattern, dirFix.KernelReplacement, destFix.KernelPattern, destFix.KernelReplacement); err != nil {
		return tether.Fixture{}, err
	}
	if merged.EnvironmentHash, err = mergeBaseStringField("environment_hash", dirFix.EnvironmentHash, destFix.EnvironmentHash); err != nil {
		return tether.Fixture{}, err
	}
	if merged.PermissionsHash, err = mergeBaseStringField("permissions_hash", dirFix.PermissionsHash, destFix.PermissionsHash); err != nil {
		return tether.Fixture{}, err
	}
	if merged.SkillsHash, err = mergeBaseStringField("skills_hash", dirFix.SkillsHash, destFix.SkillsHash); err != nil {
		return tether.Fixture{}, err
	}
	if merged.CounterPattern, err = mergeBaseStringField("counter_pattern", dirFix.CounterPattern, destFix.CounterPattern); err != nil {
		return tether.Fixture{}, err
	}
	if merged.DatePattern, merged.DateReplacement, err = mergeBasePatternPair("date_pattern", dirFix.DatePattern, dirFix.DateReplacement, destFix.DatePattern, destFix.DateReplacement); err != nil {
		return tether.Fixture{}, err
	}
	if merged.WallPattern, err = mergeBaseStringField("wall_pattern", dirFix.WallPattern, destFix.WallPattern); err != nil {
		return tether.Fixture{}, err
	}
	if merged.Namespace, err = mergeBaseStringField("namespace", dirFix.Namespace, destFix.Namespace); err != nil {
		return tether.Fixture{}, err
	}
	if merged.DefaultReminderPattern, err = mergeBaseStringField("default_reminder_pattern", dirFix.DefaultReminderPattern, destFix.DefaultReminderPattern); err != nil {
		return tether.Fixture{}, err
	}
	switch {
	case dirFix.Pinned != nil && destFix.Pinned != nil:
		if *dirFix.Pinned != *destFix.Pinned {
			return tether.Fixture{}, fmt.Errorf("base fixture conflict on pinned overrides between --fixtures-dir and destination: %w", tether.ErrConfig)
		}
		p := *dirFix.Pinned
		merged.Pinned = &p
	case dirFix.Pinned != nil || destFix.Pinned != nil:
		if dirFix.SkillsHash != "" && destFix.SkillsHash != "" {
			return tether.Fixture{}, fmt.Errorf("base fixture conflict on pinned overrides between --fixtures-dir and destination: %w", tether.ErrConfig)
		}
		if dirFix.Pinned != nil {
			p := *dirFix.Pinned
			merged.Pinned = &p
		} else {
			p := *destFix.Pinned
			merged.Pinned = &p
		}
	}
	if len(dirFix.Models) > 0 || len(destFix.Models) > 0 {
		merged.Models = make(map[string]tether.ModelFixture, len(dirFix.Models)+len(destFix.Models))
		for k, v := range dirFix.Models {
			merged.Models[k] = v
		}
		for k, v := range destFix.Models {
			if existing, ok := merged.Models[k]; ok && existing != v {
				return tether.Fixture{}, fmt.Errorf("base fixture conflict on model %q between --fixtures-dir and destination: %w", k, tether.ErrConfig)
			}
			merged.Models[k] = v
		}
	}
	return merged, nil
}

func loadRecordBase(reg *tether.Registry, fixturesDir, dest, profile, version string) (*tether.Fixture, error) {
	if !tether.ValidProfileID(profile) || !tether.ValidVersion(version) {
		return nil, tether.ErrConfig
	}
	var destFix *tether.Fixture
	if dest != "" && dest != "-" {
		f, err := tether.LoadFixtureFile(dest)
		if err == nil {
			if f.Profile != profile || f.Version != version {
				return nil, fmt.Errorf("destination fixture %s belongs to %s@%s, not %s@%s: %w", dest, f.Profile, f.Version, profile, version, tether.ErrConfig)
			}
			destFix = &f
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	if fixturesDir != "" {
		info, err := os.Stat(fixturesDir)
		if err != nil || !info.IsDir() {
			return nil, tether.ErrConfig
		}
		path := filepath.Join(fixturesDir, fmt.Sprintf("%s-%s.json", profile, version))
		f, err := tether.LoadFixtureFile(path)
		if err != nil {
			if os.IsNotExist(err) {
				return destFix, nil
			}
			return nil, err
		}
		if f.Profile != profile || f.Version != version {
			return nil, fmt.Errorf("base fixture %s belongs to %s@%s, not %s@%s: %w", path, f.Profile, f.Version, profile, version, tether.ErrConfig)
		}
		if destFix != nil {
			merged, err := mergeRecordBaseFixtures(f, *destFix)
			if err != nil {
				return nil, err
			}
			return &merged, nil
		}
		return &f, nil
	}
	if destFix != nil {
		return destFix, nil
	}
	if reg != nil {
		if existing, err := reg.LoadFixture(profile, version); err == nil {
			return &existing, nil
		}
	}
	return nil, nil
}

func darwinSystemRootTarget(cur, part string) (string, bool) {
	if runtime.GOOS != "darwin" || cur != string(filepath.Separator) {
		return "", false
	}
	if part != "var" && part != "tmp" && part != "etc" {
		return "", false
	}
	linkPath := filepath.Join(cur, part)
	target, err := os.Readlink(linkPath)
	if err != nil {
		return "", false
	}
	want := filepath.Join("private", part)
	if target != want && target != string(filepath.Separator)+want {
		return "", false
	}
	resolved := filepath.Join(string(filepath.Separator), want)
	for _, dir := range []string{filepath.Join(string(filepath.Separator), "private"), resolved} {
		fi, err := os.Lstat(dir)
		if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return "", false
		}
	}
	return resolved, true
}

func pathWalkStart(p string) (string, string, error) {
	if filepath.IsAbs(p) {
		vol := filepath.VolumeName(p)
		root := vol + string(filepath.Separator)
		return root, p[len(root):], nil
	}
	wd, err := os.Getwd()
	if err != nil {
		return "", "", err
	}
	realWD, err := filepath.EvalSymlinks(wd)
	if err != nil {
		return "", "", err
	}
	return realWD, p, nil
}

func splitNonEmptyPathParts(rest string) []string {
	rawParts := strings.Split(rest, string(filepath.Separator))
	parts := make([]string, 0, len(rawParts))
	for _, part := range rawParts {
		if part == "" {
			continue
		}
		parts = append(parts, part)
	}
	return parts
}

func validateOutputPath(p string) (string, error) {
	if p == "" || strings.ContainsRune(p, 0) || strings.HasSuffix(p, string(filepath.Separator)) {
		return "", tether.ErrConfig
	}
	cur, rest, err := pathWalkStart(p)
	if err != nil {
		return "", err
	}
	parts := splitNonEmptyPathParts(rest)
	if len(parts) == 0 {
		return "", tether.ErrConfig
	}
	if last := parts[len(parts)-1]; last == "." || last == ".." {
		return "", tether.ErrConfig
	}

	missing := false
	for i, part := range parts {
		isLast := i == len(parts)-1
		if part == "." {
			if missing {
				return "", fmt.Errorf("invalid path component %q after missing directory in %s: %w", part, p, tether.ErrConfig)
			}
			continue
		}
		if part == ".." {
			if missing {
				return "", fmt.Errorf("invalid path component %q after missing directory in %s: %w", part, p, tether.ErrConfig)
			}
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, part)
		if missing {
			cur = next
			continue
		}
		fi, err := os.Lstat(next)
		if err == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				if !isLast {
					if resolved, ok := darwinSystemRootTarget(cur, part); ok {
						cur = resolved
						continue
					}
				}
				return "", fmt.Errorf("refusing symlink component %s in %s: %w", next, p, tether.ErrConfig)
			}
			if !isLast {
				if !fi.IsDir() {
					return "", fmt.Errorf("output parent %s is not a directory: %w", next, tether.ErrConfig)
				}
				cur = next
				continue
			}
			if fi.IsDir() {
				return "", fmt.Errorf("output path %s is a directory: %w", p, tether.ErrConfig)
			}
			if err := verifySingleLinkFile(next, fi); err != nil {
				return "", err
			}
			cur = next
			continue
		}
		if os.IsNotExist(err) {
			missing = true
			cur = next
			continue
		}
		return "", err
	}
	return cur, nil
}

func resolveInputFilePath(p string) (string, error) {
	return resolveInputFilePathDepth(p, 0)
}

func resolveInputFilePathDepth(p string, depth int) (string, error) {
	if p == "" || strings.ContainsRune(p, 0) || strings.HasSuffix(p, string(filepath.Separator)) {
		return "", tether.ErrConfig
	}
	if depth > 40 {
		return "", fmt.Errorf("too many symlink levels resolving %s: %w", p, tether.ErrConfig)
	}
	cur, rest, err := pathWalkStart(p)
	if err != nil {
		return "", err
	}
	parts := splitNonEmptyPathParts(rest)
	if len(parts) == 0 {
		return "", tether.ErrConfig
	}
	if last := parts[len(parts)-1]; last == "." || last == ".." {
		return "", tether.ErrConfig
	}

	sep := string(filepath.Separator)
	missing := false
	for i, part := range parts {
		isLast := i == len(parts)-1
		if part == "." {
			if missing {
				return "", fmt.Errorf("invalid path component %q after missing directory in %s: %w", part, p, tether.ErrConfig)
			}
			continue
		}
		if part == ".." {
			if missing {
				return "", fmt.Errorf("invalid path component %q after missing directory in %s: %w", part, p, tether.ErrConfig)
			}
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, part)
		if missing {
			cur = next
			continue
		}
		fi, err := os.Lstat(next)
		if err == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				target, readErr := os.Readlink(next)
				if readErr != nil {
					return "", readErr
				}
				var rebuilt string
				if filepath.IsAbs(target) {
					rebuilt = target
				} else {
					rebuilt = cur
					if !strings.HasSuffix(rebuilt, sep) {
						rebuilt += sep
					}
					rebuilt += target
				}
				if i+1 < len(parts) {
					if !strings.HasSuffix(rebuilt, sep) {
						rebuilt += sep
					}
					rebuilt += strings.Join(parts[i+1:], sep)
				}
				return resolveInputFilePathDepth(rebuilt, depth+1)
			}
			if !isLast {
				if !fi.IsDir() {
					return "", fmt.Errorf("input parent %s is not a directory: %w", next, tether.ErrConfig)
				}
				cur = next
				continue
			}
			if fi.IsDir() {
				return "", fmt.Errorf("input path %s is a directory: %w", p, tether.ErrConfig)
			}
			cur = next
			continue
		}
		if os.IsNotExist(err) {
			missing = true
			cur = next
			continue
		}
		return "", err
	}
	return cur, nil
}

func splitExistingPrefix(p string) (string, os.FileInfo, []string, error) {
	vol := filepath.VolumeName(p)
	cur := vol + string(filepath.Separator)
	curInfo, err := os.Lstat(cur)
	if err != nil {
		return "", nil, nil, err
	}
	parts := splitNonEmptyPathParts(p[len(cur):])
	for i, part := range parts {
		if !curInfo.IsDir() {
			return cur, curInfo, parts[i:], nil
		}
		next := filepath.Join(cur, part)
		fi, err := os.Lstat(next)
		if err == nil {
			cur = next
			curInfo = fi
			continue
		}
		if os.IsNotExist(err) {
			return cur, curInfo, parts[i:], nil
		}
		return "", nil, nil, err
	}
	return cur, curInfo, nil, nil
}

func pathPartsFoldEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !strings.EqualFold(a[i], b[i]) {
			return false
		}
	}
	return true
}

func pathPartsFoldPrefix(a, b []string) bool {
	n := min(len(a), len(b))
	for i := range n {
		if !strings.EqualFold(a[i], b[i]) {
			return false
		}
	}
	return true
}

func isSameOrAncestorExisting(ancestorInfo os.FileInfo, descendantPath string) bool {
	cur := descendantPath
	for {
		if fi, err := os.Lstat(cur); err == nil && os.SameFile(ancestorInfo, fi) {
			return true
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return false
		}
		cur = parent
	}
}

func resolvedPathsAlias(a, b string) (bool, error) {
	if a == b {
		return true, nil
	}
	_, fiA, missingA, errA := splitExistingPrefix(a)
	if errA != nil {
		return false, errA
	}
	_, fiB, missingB, errB := splitExistingPrefix(b)
	if errB != nil {
		return false, errB
	}
	if !os.SameFile(fiA, fiB) {
		return false, nil
	}
	return pathPartsFoldEqual(missingA, missingB), nil
}

func outputPathsConflict(a, b string) (bool, error) {
	if a == b {
		return true, nil
	}
	sep := string(filepath.Separator)
	if strings.HasPrefix(a, b+sep) || strings.HasPrefix(b, a+sep) {
		return true, nil
	}
	existA, fiA, missingA, errA := splitExistingPrefix(a)
	if errA != nil {
		return false, errA
	}
	existB, fiB, missingB, errB := splitExistingPrefix(b)
	if errB != nil {
		return false, errB
	}
	if os.SameFile(fiA, fiB) {
		return pathPartsFoldPrefix(missingA, missingB), nil
	}
	if len(missingA) == 0 && isSameOrAncestorExisting(fiA, existB) {
		return true, nil
	}
	if len(missingB) == 0 && isSameOrAncestorExisting(fiB, existA) {
		return true, nil
	}
	return false, nil
}

func validateOutputPaths(dest, saveSession string, verifySessions []string) (string, string, []string, error) {
	validDest := dest
	if dest != "-" {
		var err error
		validDest, err = validateOutputPath(dest)
		if err != nil {
			return "", "", nil, err
		}
	}
	var validSession string
	if saveSession != "" {
		if saveSession == "-" {
			return "", "", nil, tether.ErrConfig
		}
		if dest == "-" {
			return "", "", nil, fmt.Errorf("cannot combine stdout fixture output (-) with --save-session %s: %w", saveSession, tether.ErrConfig)
		}
		var err error
		validSession, err = validateOutputPath(saveSession)
		if err != nil {
			return "", "", nil, err
		}
		conflict, err := outputPathsConflict(validDest, validSession)
		if err != nil {
			return "", "", nil, err
		}
		if conflict {
			return "", "", nil, fmt.Errorf("session output %s aliases fixture output %s: %w", saveSession, dest, tether.ErrConfig)
		}
		if _, err := os.Lstat(validSession); err == nil {
			return "", "", nil, fmt.Errorf("session output %s already exists (must be a fresh path): %w", saveSession, tether.ErrConfig)
		} else if !os.IsNotExist(err) {
			return "", "", nil, err
		}
	}
	var validVerify []string
	if len(verifySessions) > 0 {
		validVerify = make([]string, 0, len(verifySessions))
	}
	for _, vp := range verifySessions {
		resolvedVP, err := resolveInputFilePath(vp)
		if err != nil {
			return "", "", nil, err
		}
		if validDest != "" && validDest != "-" {
			alias, err := resolvedPathsAlias(resolvedVP, validDest)
			if err != nil {
				return "", "", nil, err
			}
			if alias {
				return "", "", nil, fmt.Errorf("verify session %s aliases fixture output %s: %w", vp, dest, tether.ErrConfig)
			}
		}
		if validSession != "" {
			alias, err := resolvedPathsAlias(resolvedVP, validSession)
			if err != nil {
				return "", "", nil, err
			}
			if alias {
				return "", "", nil, fmt.Errorf("verify session %s aliases session output %s: %w", vp, saveSession, tether.ErrConfig)
			}
		}
		validVerify = append(validVerify, resolvedVP)
	}
	return validDest, validSession, validVerify, nil
}

func validateFixtureBytes(formatted []byte, fix tether.Fixture) error {
	var loaded tether.Fixture
	if err := tether.StrictDecode(formatted, &loaded); err != nil {
		return fmt.Errorf("validate fixture output: %w", err)
	}
	if !tether.ValidProfileID(loaded.Profile) || !tether.ValidVersion(loaded.Version) {
		return tether.ErrConfig
	}
	if loaded.Profile != fix.Profile || loaded.Version != fix.Version {
		return fmt.Errorf("fixture output belongs to %s@%s, not %s@%s: %w", loaded.Profile, loaded.Version, fix.Profile, fix.Version, tether.ErrConfig)
	}
	return nil
}

func mkdirAllTrackNew(dir string, perm os.FileMode) ([]string, error) {
	var missing []string
	cur := dir
	for {
		fi, err := os.Lstat(cur)
		if err == nil {
			if !fi.IsDir() {
				return nil, fmt.Errorf("output parent %s is not a directory: %w", cur, tether.ErrConfig)
			}
			break
		}
		if !os.IsNotExist(err) {
			return nil, err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return nil, err
		}
		missing = append(missing, cur)
		cur = parent
	}
	var created []string
	for i := len(missing) - 1; i >= 0; i-- {
		if err := os.Mkdir(missing[i], perm); err != nil {
			removeEmptyDirs(created)
			return nil, err
		}
		created = append(created, missing[i])
	}
	return created, nil
}

func removeEmptyDirs(dirs []string) {
	for i := len(dirs) - 1; i >= 0; i-- {
		_ = os.Remove(dirs[i])
	}
}

func verifySingleLinkFile(path string, fi os.FileInfo) error {
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink output path %s: %w", path, tether.ErrConfig)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("output path %s is not a regular file: %w", path, tether.ErrConfig)
	}
	nlink, err := fileLinkCount(path, fi)
	if err != nil {
		return fmt.Errorf("verify link count for %s: %v: %w", path, err, tether.ErrConfig)
	}
	if nlink != 1 {
		return fmt.Errorf("refusing hard-linked output path %s (nlink=%d): %w", path, nlink, tether.ErrConfig)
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
				return fmt.Errorf("output path %s changed before write: %w", path, tether.ErrConfig)
			}
			return err
		}
		if err := verifySingleLinkFile(path, curInfo); err != nil {
			return err
		}
		if !os.SameFile(origInfo, curInfo) {
			return fmt.Errorf("output path %s changed before write: %w", path, tether.ErrConfig)
		}
	} else if err == nil {
		return fmt.Errorf("output path %s changed before write: %w", path, tether.ErrConfig)
	} else if !os.IsNotExist(err) {
		return err
	}

	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	renamed = true
	return nil
}

func writeNewFileExclusive(path string, data []byte, perm os.FileMode) (os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return nil, err
	}
	info, statErr := f.Stat()
	n, writeErr := f.Write(data)
	if writeErr == nil && n != len(data) {
		writeErr = io.ErrShortWrite
	}
	var syncErr error
	if statErr == nil && writeErr == nil {
		syncErr = f.Sync()
	}
	closeErr := f.Close()
	if statErr != nil || writeErr != nil || syncErr != nil || closeErr != nil {
		_ = os.Remove(path)
		if statErr != nil {
			return nil, statErr
		}
		if writeErr != nil {
			return nil, writeErr
		}
		if syncErr != nil {
			return nil, syncErr
		}
		return nil, closeErr
	}
	return info, nil
}

func verifyDestDistinctFromSession(validDest string, sessInfo os.FileInfo, dest, saveSession string) error {
	existPath, existInfo, missing, err := splitExistingPrefix(validDest)
	if err != nil {
		return err
	}
	if os.SameFile(existInfo, sessInfo) {
		return fmt.Errorf("session output %s aliases fixture output %s: %w", saveSession, dest, tether.ErrConfig)
	}
	if len(missing) == 0 {
		if existInfo.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink component %s in %s: %w", existPath, dest, tether.ErrConfig)
		}
		if existInfo.IsDir() {
			return fmt.Errorf("session output %s aliases fixture output %s: %w", saveSession, dest, tether.ErrConfig)
		}
		return verifySingleLinkFile(existPath, existInfo)
	}
	if !existInfo.IsDir() {
		return fmt.Errorf("output parent %s is not a directory: %w", existPath, tether.ErrConfig)
	}
	return nil
}

func publishRecordOutputs(dest, saveSession string, fix tether.Fixture, formatted, formattedSession []byte, output io.Writer) error {
	if output == nil || !tether.ValidProfileID(fix.Profile) || !tether.ValidVersion(fix.Version) {
		return tether.ErrConfig
	}
	validDest, validSession, _, err := validateOutputPaths(dest, saveSession, nil)
	if err != nil {
		return err
	}
	if err := validateFixtureBytes(formatted, fix); err != nil {
		return err
	}
	if validDest == "-" {
		_, err := output.Write(formatted)
		return err
	}
	if existing, err := tether.LoadFixtureFile(validDest); err == nil {
		if existing.Profile != fix.Profile || existing.Version != fix.Version {
			return fmt.Errorf("destination fixture %s belongs to %s@%s, not %s@%s: %w", dest, existing.Profile, existing.Version, fix.Profile, fix.Version, tether.ErrConfig)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	var (
		sessInfo        os.FileInfo
		createdSessDirs []string
	)
	cleanupSession := func() {
		if validSession != "" {
			_ = os.Remove(validSession)
			removeEmptyDirs(createdSessDirs)
		}
	}
	if validSession != "" {
		sess, err := tether.DecodeRecordedSession(formattedSession)
		if err != nil {
			return fmt.Errorf("validate session output: %w", err)
		}
		if sess.Profile != fix.Profile || sess.Version != fix.Version {
			return fmt.Errorf("session output belongs to %s@%s, not %s@%s: %w", sess.Profile, sess.Version, fix.Profile, fix.Version, tether.ErrConfig)
		}
		createdSessDirs, err = mkdirAllTrackNew(filepath.Dir(validSession), 0755)
		if err != nil {
			return fmt.Errorf("create output directory: %w", err)
		}
		sessInfo, err = writeNewFileExclusive(validSession, formattedSession, 0600)
		if err != nil {
			removeEmptyDirs(createdSessDirs)
			if os.IsExist(err) {
				return fmt.Errorf("session output %s already exists (must be a fresh path): %w", saveSession, tether.ErrConfig)
			}
			return fmt.Errorf("write session file: %w", err)
		}
		if err := verifyDestDistinctFromSession(validDest, sessInfo, dest, saveSession); err != nil {
			cleanupSession()
			return err
		}
	}
	createdDestDirs, err := mkdirAllTrackNew(filepath.Dir(validDest), 0755)
	if err != nil {
		cleanupSession()
		return fmt.Errorf("create output directory: %w", err)
	}
	if validSession != "" {
		if err := verifyDestDistinctFromSession(validDest, sessInfo, dest, saveSession); err != nil {
			removeEmptyDirs(createdDestDirs)
			cleanupSession()
			return err
		}
	}
	if err := writeRegularFileNoHardLinks(validDest, formatted, 0644); err != nil {
		removeEmptyDirs(createdDestDirs)
		cleanupSession()
		return fmt.Errorf("write fixture file: %w", err)
	}
	_, err = fmt.Fprintf(output, "%s\n", dest)
	return err
}

func executeRecord(ctx context.Context, args []string, output io.Writer, starter tether.Starter) error {
	flags := flag.NewFlagSet("agent-tether record", flag.ContinueOnError)
	profile := flags.String("profile", "", "Profile ID to record (for example claude or codex).")
	image := flags.String("image", "", "Supply an immutable local Docker image ID.")
	runtime := flags.String("runtime", tether.DefaultProductionRuntime, "Select runsc (default) or runc (requires -allow-runc).")
	allowRunc := flags.Bool("allow-runc", false, "Allow host-kernel runc instead of the default gVisor (runsc) production runtime.")
	model := flags.String("model", "", "Model name to record (defaults to the profile's default model).")
	printDefaultModel := flags.Bool("print-default-model", false, "Print the default recording model for the profile and exit.")
	modelNeutral := flags.Bool("model-neutral", false, "Opt into neutral model launch instead of preserving a policy's pinned model flag.")
	outPath := flags.String("out", "", "Destination fixture file path, or '-' for stdout (defaults to profiles/fixtures/<profile>-<version>.json).")
	profilesDir := flags.String("profiles-dir", "", "Optional directory of additional profile JSON files.")
	fixturesDir := flags.String("fixtures-dir", "", "Optional directory of existing fixtures to merge model entries into.")
	saveSession := flags.String("save-session", "", "Optional file path to save the recorded capture session for later reverification (requires a file --out path, not '-').")
	var verifySessionPaths stringSliceFlag
	flags.Var(&verifySessionPaths, "verify-session", "Path to a previously saved capture session JSON file to reverify against the merged fixture (repeatable).")
	timeout := flags.Duration("timeout", 2*time.Minute, "Limit the recording run.")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return fmt.Errorf("%w: %w", tether.ErrConfig, err)
	}
	if flags.NArg() != 0 || *profile == "" || *timeout <= 0 {
		return tether.ErrConfig
	}
	// The flags are the operator's runtime policy; a recording runs in a
	// container, so insecure-dev is never admitted.
	admitted, err := tether.RuntimePolicy{AllowRunc: *allowRunc}.Admit(*runtime)
	if err != nil {
		return err
	}

	reg, p, err := loadRecordRegistry(*profilesDir, *profile)
	if err != nil {
		return err
	}
	if !tether.ValidProfileID(p.ID) || !tether.ValidVersion(p.Version) {
		return tether.ErrConfig
	}
	if *printDefaultModel {
		_, err = fmt.Fprintln(output, tether.DefaultRecordModel(p.CodecName()))
		return err
	}
	cfg := tether.Config{
		Image:     *image,
		Heartbeat: time.Second,
		Lease:     15 * time.Second,
		Grace:     2 * time.Second,
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	dest := *outPath
	if dest == "" {
		dest = filepath.Join("profiles", "fixtures", fmt.Sprintf("%s-%s.json", p.ID, p.Version))
	}
	validDest, _, validVerify, err := validateOutputPaths(dest, *saveSession, verifySessionPaths)
	if err != nil {
		return err
	}
	base, err := loadRecordBase(reg, *fixturesDir, validDest, p.ID, p.Version)
	if err != nil {
		return err
	}
	var verifySessions []tether.RecordedSession
	for _, sessPath := range validVerify {
		sess, err := tether.LoadRecordedSessionFile(sessPath)
		if err != nil {
			return err
		}
		if sess.Profile != p.ID || sess.Version != p.Version {
			return fmt.Errorf("verify session %s belongs to %s@%s, not %s@%s: %w", sessPath, sess.Profile, sess.Version, p.ID, p.Version, tether.ErrConfig)
		}
		verifySessions = append(verifySessions, sess)
	}

	effectiveModel := *model
	if effectiveModel == "" {
		effectiveModel = tether.DefaultRecordModel(p.CodecName())
	}

	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	fix, captures, err := tether.RecordFixture(ctx, tether.RecordOptions{
		Profile:        p.ID,
		Runtime:        admitted,
		Model:          effectiveModel,
		ModelNeutral:   *modelNeutral,
		Config:         cfg,
		Registry:       reg,
		Starter:        starter,
		Base:           base,
		VerifySessions: verifySessions,
		Authority:      &localAuthority{},
	})
	if err != nil {
		return err
	}
	formatted, err := tether.FormatFixture(fix)
	if err != nil {
		return err
	}
	var formattedSession []byte
	if *saveSession != "" {
		formattedSession, err = tether.FormatRecordedSession(tether.RecordedSession{
			Profile:      p.ID,
			Version:      p.Version,
			Model:        effectiveModel,
			ModelNeutral: *modelNeutral,
			Captures:     captures,
		})
		if err != nil {
			return err
		}
	}
	return publishRecordOutputs(dest, *saveSession, fix, formatted, formattedSession, output)
}
