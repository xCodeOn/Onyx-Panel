package migrate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

// The panel qualification receipt binds the panel binary. A separately
// signed core qualification binds a stats-enabled TUIC binary to the entire
// exact release manifest and target version, preventing release-key-only
// substitution of a core while the panel digest stays unchanged.
type MigrationCoreQualification struct {
	ReleaseID  string `json:"release_id"`
	Target     string `json:"target"`
	TUICSHA256 string `json:"tuic_sha256"`
}

func VerifyMigrationCoreQualification(raw, sig []byte, key ed25519.PublicKey, releaseID, target, digest string) error {
	if len(raw) == 0 || len(raw) > 64<<10 || len(sig) != ed25519.SignatureSize || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, raw, sig) {
		return errors.New("independent TUIC core qualification signature invalid")
	}
	var m MigrationCoreQualification
	if json.Unmarshal(raw, &m) != nil {
		return errors.New("invalid TUIC core qualification")
	}
	canonical, e := json.Marshal(m)
	if e != nil || !bytes.Equal(raw, canonical) || !hashValid(m.ReleaseID) || !hashValid(m.TUICSHA256) || !versionPattern.MatchString(m.Target) || m.ReleaseID != releaseID || m.Target != target || m.TUICSHA256 != digest {
		return errors.New("independent TUIC core qualification does not match exact release and core")
	}
	return nil
}

type migrationMetadataProvision struct {
	Files                         map[string][]byte
	CorePath, CoreDigest          string
	CreateCoreDir, CreateTUICUnit bool
}

const pinnedOpenFluxDigest = "c90cb197e4ba7c288a55e864f707f53dc82695c6f66ebc42418aba5e05ad7d58"
const dormantTUICConfigPath = "/etc/onyx-panel-tuic/config.json"
const dormantTUICUnitPath = "/etc/systemd/system/onyx-panel-tuic.service"

func dormantTUICEligible(registry, xray profilesObject) error {
	users, e := preflightRows(registry["users"])
	if e != nil {
		return e
	}
	for _, u := range users {
		if u["protocol"] != "tuic" {
			continue
		}
		enabled, exists := u["enabled"]
		if !exists {
			return errors.New("active TUIC requires separately qualified supervised transport switch")
		}
		b, ok := enabled.(bool)
		if !ok || b {
			return errors.New("active or ambiguous TUIC requires separately qualified transport switch")
		}
	}
	rows, e := preflightRows(xray["inbounds"])
	if e != nil {
		return e
	}
	for _, r := range rows {
		if r["protocol"] == "tuic" || r["tag"] == "tuic5" || r["tag"] == "tuic-bridge" {
			return errors.New("legacy or configured TUIC inbound requires separately qualified transport switch")
		}
	}
	return nil
}
func verifyMigrationDormantTUICRegistry(xgid int) error {
	u, e := preflightRead("/etc/onyx-panel/users.json", 0600, 0, 64<<20)
	if e != nil {
		return e
	}
	registry, e := preflightObject(u)
	if e != nil {
		return e
	}
	x, e := preflightRead("/etc/onyx-panel-xray/config.json", 0640, xgid, 64<<20)
	if e != nil {
		return e
	}
	xray, e := preflightObject(x)
	if e != nil {
		return e
	}
	return dormantTUICEligible(registry, xray)
}

func chooseDormantBridgePort(ctxlessRows map[string]string) (int, error) {
	for port := 10087; port <= 10119; port++ {
		ok := true
		for name, raw := range ctxlessRows {
			rows, e := preflightBridgeRows(raw, port, strings.HasSuffix(name, "6"), strings.HasPrefix(name, "udp"))
			if e != nil || len(rows) > 0 {
				ok = false
				break
			}
		}
		if ok {
			return port, nil
		}
	}
	return 0, errors.New("no collision-free reserved TUIC bridge port")
}
func approvedTUICAsset(req ReleaseMigrationRequest, m update.Manifest, id string, key ed25519.PublicKey) (string, string, error) {
	f, ok := req.Fetcher.(update.DirectoryFetcher)
	if !ok {
		return "", "", errors.New("TUIC core qualification requires local signed offline package")
	}
	var asset update.Artifact
	for _, a := range m.Files {
		if a.Path == "assets/sing-box-stats-linux-amd64" {
			asset = a
		}
	}
	if !hashValid(asset.SHA256) || asset.Mode != 0755 || asset.Size <= 0 {
		return "", "", errors.New("missing independently signed separate TUIC stats core asset")
	}
	parent := filepath.Dir(f.Directory)
	raw, e := trustedRootFile(filepath.Join(parent, "core-qualification.json"), 64<<10)
	if e != nil {
		return "", "", errors.New("independent TUIC core qualification receipt required")
	}
	sig, e := trustedRootFile(filepath.Join(parent, "core-qualification.sig"), ed25519.SignatureSize)
	if e != nil {
		return "", "", e
	}
	if e = VerifyMigrationCoreQualification(raw, sig, key, id, m.Version, asset.SHA256); e != nil {
		return "", "", e
	}
	path := filepath.Join(f.Directory, asset.Path)
	file, e := preflightBinary(path, asset.SHA256, 256<<20)
	if e != nil {
		return "", "", errors.New("signed offline separate TUIC core binary unavailable")
	}
	fi, e := file.Stat()
	file.Close()
	if e != nil || fi.Size() != asset.Size {
		return "", "", errors.New("signed offline TUIC core size mismatch")
	}
	return path, asset.SHA256, nil
}

// Missing /etc unit must not shadow a vendor definition, runtime-generated
// unit, drop-in or stale alias. Only directory entry/link metadata is read.
func dormantUnitMustBeUnclaimed(root string) error {
	for _, base := range []string{"etc/systemd/system", "usr/lib/systemd/system", "lib/systemd/system", "usr/local/lib/systemd/system", "run/systemd/system", "run/systemd/transient", "etc/systemd/system.control", "run/systemd/system.control"} {
		dir := filepath.Join(root, base)
		for _, name := range []string{"onyx-panel-tuic.service", "onyx-panel-tuic.service.d"} {
			if _, e := os.Lstat(filepath.Join(dir, name)); !errors.Is(e, os.ErrNotExist) {
				return errors.New("existing TUIC unit/drop-in or alias prevents dormant provisioning")
			}
		}
		entries, e := os.ReadDir(dir)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil || len(entries) > 8192 {
			return errors.New("systemd alias inventory unavailable")
		}
		checked := 0
		inspect := func(dir string, entries []os.DirEntry) error {
			for _, v := range entries {
				checked++
				if checked > 16384 {
					return errors.New("systemd alias inventory bound exceeded")
				}
				if v.Name() == "onyx-panel-tuic.service" {
					return errors.New("existing TUIC unit alias prevents dormant provisioning")
				}
				if v.Type()&os.ModeSymlink != 0 {
					target, e := os.Readlink(filepath.Join(dir, v.Name()))
					if e != nil {
						return e
					}
					if filepath.Base(target) == "onyx-panel-tuic.service" {
						return errors.New("existing TUIC alias prevents dormant provisioning")
					}
				}
			}
			return nil
		}
		if e = inspect(dir, entries); e != nil {
			return e
		}
		if base == "etc/systemd/system" || base == "run/systemd/system" {
			for _, v := range entries {
				if !v.IsDir() || !(strings.HasSuffix(v.Name(), ".wants") || strings.HasSuffix(v.Name(), ".requires")) {
					continue
				}
				children, e := os.ReadDir(filepath.Join(dir, v.Name()))
				if e != nil {
					return e
				}
				if e = inspect(filepath.Join(dir, v.Name()), children); e != nil {
					return e
				}
			}
		}
	}
	return nil
}
func planMigrationMetadata(req ReleaseMigrationRequest, m update.Manifest, id string, key ed25519.PublicKey, permit *RuntimePermit) (migrationMetadataProvision, error) {
	out := migrationMetadataProvision{Files: map[string][]byte{}}
	if !LiveExecutionAllowed() {
		return out, ErrProductionLocked
	}
	if _, ok := permit.AuthorityIdentity(); !ok || (req.Operator == nil && !ProductionAllowed()) {
		return out, ErrProductionLocked
	}
	if req.Operator != nil {
		a, idFromAuth, ok := req.Operator.Identity()
		permitID, permitOK := permit.AuthorityIdentity()
		if !ok || !permitOK || !permit.OperatorTrial() || permitID != idFromAuth || !permit.AllowsLive(m.Version, a.PanelSHA256) {
			return out, errors.New("operator core provisioning authority mismatch")
		}
		if _, e := verifyOperatorMigrationIdentity(*req.Operator, m, id, a.PanelSHA256); e != nil {
			return out, e
		}
	}
	for _, a := range []struct {
		path, binary, pinned string
		limit                int64
	}{{XrayDigestPath, "/opt/onyx-panel/xray/xray", XrayVerifiedBaselineBinarySHA256, 128 << 20}, {OpenFluxDigestPath, "/opt/onyx-panel/openflux/openflux", pinnedOpenFluxDigest, 256 << 20}} {
		if b, e := preflightRead(a.path, 0600, 0, 128); e == nil {
			current, err := preflightDigest(b)
			if err != nil {
				return out, err
			}
			if req.Operator != nil && current != a.pinned {
				return out, errors.New("operator trial requires pinned existing core, no replacement")
			}
			continue
		} else if !errors.Is(e, os.ErrNotExist) {
			return out, errors.New("existing core metadata is not qualified; no overwrite")
		}
		f, e := preflightBinary(a.binary, a.pinned, a.limit)
		if e != nil {
			return out, errors.New("existing core missing or differs from independently approved offline pin")
		}
		f.Close()
		out.Files[a.path] = []byte(a.pinned + "\n")
	}
	coreExists := false
	if fi, e := os.Lstat(TUICCorePath); e == nil {
		if !fi.Mode().IsRegular() {
			return out, errors.New("existing separate TUIC core unsafe")
		}
		coreExists = true
	} else if !errors.Is(e, os.ErrNotExist) {
		return out, e
	}
	currentDigest := ""
	if b, e := preflightRead(TUICDigestPath, 0600, 0, 128); e == nil {
		currentDigest, e = preflightDigest(b)
		if e != nil {
			return out, e
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return out, e
	}
	if req.Operator != nil && currentDigest != "" && currentDigest != operatorTUICAssetSHA256 {
		return out, errors.New("operator trial requires pinned separate TUIC stats core, no replacement")
	}
	if currentDigest == "" || !coreExists {
		var path, digest string
		var e error
		if req.Operator != nil {
			f, ok := req.Fetcher.(update.DirectoryFetcher)
			if !ok {
				return out, errors.New("operator core provisioning requires exact local signed package")
			}
			path, digest, e = approvedOperatorTUICAsset(context.Background(), f, m, id, *req.Operator)
		} else {
			path, digest, e = approvedTUICAsset(req, m, id, key)
		}
		if e != nil {
			return out, e
		}
		if currentDigest != "" && currentDigest != digest {
			return out, errors.New("existing TUIC core pin differs from separately qualified package")
		}
		if coreExists {
			f, e := preflightBinary(TUICCorePath, digest, 256<<20)
			if e != nil {
				return out, errors.New("installed TUIC core differs from signed asset")
			}
			f.Close()
		} else {
			out.CorePath = path
			out.CoreDigest = digest
			if _, e = os.Lstat(filepath.Dir(TUICCorePath)); errors.Is(e, os.ErrNotExist) {
				out.CreateCoreDir = true
			} else if e != nil {
				return out, e
			}
		}
		if currentDigest == "" {
			out.Files[TUICDigestPath] = []byte(digest + "\n")
		}
	}
	xgid, e := preflightGroup("xray")
	if e != nil {
		return out, e
	}
	missing := map[string]bool{}
	for _, a := range []struct {
		path      string
		mode      os.FileMode
		gid, size int
	}{{TUICBridgeKeyPath, 0600, 0, 32}, {TUICBridgePortPath, 0600, 0, 16}, {dormantTUICConfigPath, 0640, xgid, 64 << 20}} {
		if _, e := os.Lstat(a.path); errors.Is(e, os.ErrNotExist) {
			for parent := filepath.Dir(a.path); parent != "/"; parent = filepath.Dir(parent) {
				fi, er := os.Lstat(parent)
				if errors.Is(er, os.ErrNotExist) {
					continue
				}
				if er != nil || !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
					return out, errors.New("unsafe missing TUIC parent")
				}
				st, ok := fi.Sys().(*syscall.Stat_t)
				if !ok || st.Uid != 0 {
					return out, errors.New("untrusted missing TUIC parent")
				}
			}
			missing[a.path] = true
			continue
		}
		if b, e := preflightRead(a.path, a.mode, a.gid, a.size); e == nil {
			if a.path == TUICBridgeKeyPath && !nonZero(b, 32) {
				return out, errors.New("existing TUIC bridge key invalid")
			}
			if a.path == TUICBridgePortPath {
				if _, e = preflightBridgePort(b); e != nil {
					return out, e
				}
			}
		} else if errors.Is(e, os.ErrNotExist) {
			missing[a.path] = true
		} else {
			return out, errors.New("existing separate TUIC metadata/config unsafe")
		}
	}
	if unit, e := preflightRead(dormantTUICUnitPath, 0644, 0, 64<<10); e == nil {
		if string(unit) != NativeTUICUnitContent() {
			return out, errors.New("existing separate TUIC unit differs from approved native unit")
		}
	} else if errors.Is(e, os.ErrNotExist) {
		if e = dormantUnitMustBeUnclaimed("/"); e != nil {
			return out, e
		}
		missing[dormantTUICUnitPath] = true
	} else {
		return out, errors.New("existing TUIC unit unsafe")
	}
	if req.Operator != nil || len(missing) > 0 || out.CorePath != "" {
		if e = verifyMigrationDormantTUICRegistry(xgid); e != nil {
			return out, e
		}
		if missing[TUICBridgeKeyPath] {
			b := make([]byte, 32)
			if _, e = rand.Read(b); e != nil {
				return out, e
			}
			out.Files[TUICBridgeKeyPath] = b
		}
		if missing[TUICBridgePortPath] {
			rows := map[string]string{}
			for _, name := range []string{"tcp", "tcp6", "udp", "udp6"} {
				f, e := os.Open("/proc/net/" + name)
				if errors.Is(e, os.ErrNotExist) && strings.HasSuffix(name, "6") {
					continue
				}
				if e != nil {
					return out, e
				}
				b, e := io.ReadAll(io.LimitReader(f, (8<<20)+1))
				f.Close()
				if e != nil || len(b) > 8<<20 {
					return out, errors.New("kernel port inventory unavailable")
				}
				rows[name] = string(b)
			}
			port, e := chooseDormantBridgePort(rows)
			if e != nil {
				return out, e
			}
			out.Files[TUICBridgePortPath] = []byte(strconv.Itoa(port) + "\n")
		}
		if missing[dormantTUICConfigPath] {
			out.Files[dormantTUICConfigPath] = []byte(`{"log":{"level":"warn"},"inbounds":[],"outbounds":[{"type":"direct","tag":"direct"}]}` + "\n")
		}
		if missing[dormantTUICUnitPath] {
			out.CreateTUICUnit = true
			out.Files[dormantTUICUnitPath] = []byte(NativeTUICUnitContent())
		}
	}
	return out, nil
}
func migrationTemp(path, digest string) string {
	return filepath.Join(filepath.Dir(path), ".onyx-migration-"+hash([]byte(path + "\x00" + digest))[:24])
}
func publishMigrationFile(path string, reader io.Reader, size int64, digest string, mode os.FileMode, gid int) error {
	if _, e := os.Lstat(path); !errors.Is(e, os.ErrNotExist) {
		return errors.New("migration artifact appeared outside transaction")
	}
	temp := migrationTemp(path, digest)
	fd, e := unix.Open(temp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), temp)
	n, e := io.Copy(f, io.LimitReader(reader, size+1))
	if e == nil && n != size {
		e = errors.New("migration artifact size mismatch")
	}
	if e == nil {
		e = f.Chown(0, gid)
	}
	if e == nil {
		e = f.Chmod(mode)
	}
	if e == nil {
		e = f.Sync()
	}
	c := f.Close()
	if e == nil {
		e = c
	}
	if e != nil {
		return e
	}
	actual, e := preflightOpen(temp, mode, gid, size)
	if e != nil {
		return e
	}
	h := sha256.New()
	n, e = io.Copy(h, io.LimitReader(actual, size+1))
	actual.Close()
	if e != nil || n != size || hex.EncodeToString(h.Sum(nil)) != digest {
		return errors.New("migration artifact digest mismatch")
	}
	if e = unix.Renameat2(unix.AT_FDCWD, temp, unix.AT_FDCWD, path, unix.RENAME_NOREPLACE); e != nil {
		return e
	}
	return fsyncDir(filepath.Dir(path))
}
func ensureDormantDir(path string, mode os.FileMode, uid, gid int) error {
	if fi, e := os.Lstat(path); e == nil {
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || !fi.IsDir() || fi.Mode().Perm() != mode || int(st.Uid) != uid || int(st.Gid) != gid {
			return errors.New("existing dormant TUIC directory ownership mismatch")
		}
		return nil
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if e := os.Mkdir(path, 0700); e != nil {
		return e
	}
	if e := os.Chown(path, uid, gid); e != nil {
		return e
	}
	if e := os.Chmod(path, mode); e != nil {
		return e
	}
	return fsyncDir(filepath.Dir(path))
}
func (p migrationMetadataProvision) Apply(permit *RuntimePermit) error {
	if !LiveExecutionAllowed() {
		return ErrProductionLocked
	}
	if _, ok := permit.AuthorityIdentity(); !ok {
		return ErrProductionLocked
	}
	xgid, e := preflightGroup("xray")
	if e != nil {
		return e
	}
	if p.CorePath != "" {
		if e = ensureDormantDir(filepath.Dir(TUICCorePath), 0755, 0, 0); e != nil {
			return e
		}
		f, e := preflightBinary(p.CorePath, p.CoreDigest, 256<<20)
		if e != nil {
			return e
		}
		fi, e := f.Stat()
		if e != nil {
			f.Close()
			return e
		}
		e = publishMigrationFile(TUICCorePath, f, fi.Size(), p.CoreDigest, 0755, 0)
		f.Close()
		if e != nil {
			return e
		}
	}
	if _, ok := p.Files[dormantTUICConfigPath]; ok {
		u, e := user.Lookup("xray")
		if e != nil {
			return e
		}
		uid, e := strconv.Atoi(u.Uid)
		if e != nil || uid <= 0 {
			return errors.New("invalid Xray account")
		}
		if e = ensureDormantDir("/etc/onyx-panel-tuic", 0750, 0, xgid); e != nil {
			return e
		}
		if e = ensureDormantDir("/var/lib/onyx-panel-tuic", 0700, uid, xgid); e != nil {
			return e
		}
	}
	for path, b := range p.Files {
		mode, gid := os.FileMode(0600), 0
		switch path {
		case XrayDigestPath, TUICDigestPath, OpenFluxDigestPath:
			if _, e := preflightDigest(b); e != nil {
				return e
			}
		case TUICBridgeKeyPath:
			if !nonZero(b, 32) {
				return errors.New("invalid prospective bridge key")
			}
		case TUICBridgePortPath:
			if _, e := preflightBridgePort(b); e != nil {
				return e
			}
		case dormantTUICConfigPath:
			mode = 0640
			gid = xgid
		case dormantTUICUnitPath:
			if string(b) != NativeTUICUnitContent() {
				return errors.New("invalid dormant TUIC unit")
			}
			mode = 0644
		default:
			return errors.New("unapproved migration metadata target")
		}
		if e = publishMigrationFile(path, bytes.NewReader(b), int64(len(b)), hash(b), mode, gid); e != nil {
			return e
		}
	}
	return nil
}
func rollbackProvisionedTUIC(j releaseReceipt, permit *RuntimePermit) error {
	if !LiveExecutionAllowed() || !permit.AllowsLive(j.Target, j.BinaryHash) {
		return ErrProductionLocked
	}
	if id, ok := permit.AuthorityIdentity(); !ok || (j.OperatorAuthorizationID != "" && id != j.OperatorAuthorizationID) || (j.OperatorAuthorizationID == "" && !ProductionAllowed()) {
		return ErrProductionLocked
	}
	if j.ProvisionedTUICDigest != "" {
		for _, p := range []string{migrationTemp(TUICCorePath, j.ProvisionedTUICDigest), TUICCorePath} {
			fi, e := os.Lstat(p)
			if errors.Is(e, os.ErrNotExist) {
				continue
			} else if e != nil || !fi.Mode().IsRegular() {
				return errors.New("unexpected provisioned TUIC artifact")
			}
			if p == TUICCorePath {
				f, e := preflightBinary(p, j.ProvisionedTUICDigest, 256<<20)
				if e != nil {
					return errors.New("created TUIC core changed during rollback")
				}
				f.Close()
			} else {
				st, ok := fi.Sys().(*syscall.Stat_t)
				if !ok || st.Uid != 0 || st.Nlink != 1 || fi.Mode().Perm()&0022 != 0 {
					return errors.New("unexpected partial TUIC temp artifact")
				}
			}
			if e := os.Remove(p); e != nil {
				return e
			}
			if e := fsyncDir(filepath.Dir(p)); e != nil {
				return e
			}
		}
	}
	if j.ProvisionedTUICCoreDir {
		if e := os.Remove(filepath.Dir(TUICCorePath)); e != nil && !errors.Is(e, os.ErrNotExist) {
			return errors.New("created TUIC core directory now nonempty")
		}
		if e := fsyncDir(filepath.Dir(filepath.Dir(TUICCorePath))); e != nil {
			return e
		}
	}
	if j.ProvisionedTUICUnit {
		digest := hash([]byte(NativeTUICUnitContent()))
		for _, p := range []string{migrationTemp(dormantTUICUnitPath, digest), dormantTUICUnitPath} {
			fi, e := os.Lstat(p)
			if errors.Is(e, os.ErrNotExist) {
				continue
			} else if e != nil || !fi.Mode().IsRegular() {
				return errors.New("unexpected dormant TUIC unit rollback path")
			}
			if p == dormantTUICUnitPath {
				b, e := preflightRead(p, 0644, 0, 64<<10)
				if e != nil || hash(b) != digest {
					return errors.New("created dormant TUIC unit changed")
				}
			} else {
				st, ok := fi.Sys().(*syscall.Stat_t)
				if !ok || st.Uid != 0 || st.Nlink != 1 || fi.Mode().Perm()&0022 != 0 {
					return errors.New("unexpected TUIC unit temp")
				}
			}
			if e := os.Remove(p); e != nil {
				return e
			}
			if e := fsyncDir(filepath.Dir(p)); e != nil {
				return e
			}
		}
	}
	return nil
}
