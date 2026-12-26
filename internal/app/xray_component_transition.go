package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

const xrayInstalledProofPath = componentDir + "/xray-installed.json"
const openFluxInstalledProofPath = componentDir + "/openflux-installed.json"

func managedCorePin(component string) (string, string, bool) {
	switch component {
	case "xray":
		return migrate.XrayDigestPath, xrayInstalledProofPath, true
	case "openflux":
		return migrate.OpenFluxDigestPath, openFluxInstalledProofPath, true
	}
	return "", "", false
}
func hasManagedCorePin(component string) bool { _, _, ok := managedCorePin(component); return ok }

type componentPinSnapshot struct {
	Raw            []byte
	UID, GID, Mode uint32
}
type componentInstalledProof struct {
	JobID, PackageID    string
	Manifest, Signature []byte
}
type xrayTransitionRuntime interface {
	BeforeXraySwitch(context.Context, string) error
	RebindXrayDigest(context.Context, string) error
}

func (c *NativeComponentController) readCorePin(component string) (componentPinSnapshot, error) {
	var p componentPinSnapshot
	path, _, ok := managedCorePin(component)
	if !ok {
		return p, errors.New("component digest pin unavailable")
	}
	// Legacy OpenFlux traversal deliberately makes /etc/onyx-panel 0710.
	// The pinned file itself remains private 0600 root:root; parent group
	// execute does not confer file access. Open/verify the same descriptor.
	f, st, e := c.openFile(c.path(path), 128, false)
	if e != nil {
		return p, e
	}
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, 129))
	if len(raw) > 128 || int64(len(raw)) != st.Size() {
		return p, errors.New("component digest pin changed")
	}
	if e != nil || !updateHex(strings.TrimSpace(string(raw)), 32) {
		return p, errors.New("component digest pin invalid")
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || st.Mode().Perm() != 0600 || c.Root == "/" && owner.Gid != 0 {
		return p, errors.New("component digest pin ownership invalid")
	}
	return componentPinSnapshot{Raw: raw, UID: owner.Uid, GID: owner.Gid, Mode: 0600}, nil
}
func (c *NativeComponentController) writeCorePin(component string, raw []byte, owner componentPinSnapshot) error {
	path, _, ok := managedCorePin(component)
	if !ok {
		return errors.New("component digest pin unavailable")
	}
	p := c.path(path)
	if e := c.secureDir(filepath.Dir(p), false); e != nil {
		return e
	}
	if owner.Mode != 0600 || owner.UID != uint32(os.Geteuid()) || !updateHex(strings.TrimSpace(string(raw)), 32) {
		return errors.New("component pin metadata invalid")
	}
	temp, e := os.CreateTemp(filepath.Dir(p), ".onyx-core-pin-")
	if e != nil {
		return e
	}
	defer os.Remove(temp.Name())
	defer temp.Close()
	if e = temp.Chown(int(owner.UID), int(owner.GID)); e != nil {
		return e
	}
	if e = temp.Chmod(0600); e != nil {
		return e
	}
	if _, e = temp.Write(raw); e != nil {
		return e
	}
	if e = temp.Sync(); e != nil {
		return e
	}
	if e = temp.Close(); e != nil {
		return e
	}
	if e = os.Rename(temp.Name(), p); e != nil {
		return e
	}
	return syncFluxDir(filepath.Dir(p))
}
func (c *NativeComponentController) verifyCorePin(component, digest string) error {
	p, e := c.readCorePin(component)
	if e != nil || strings.TrimSpace(string(p.Raw)) != digest {
		return errors.New("installed component digest pin mismatch")
	}
	return nil
}
func (c *NativeComponentController) publishCoreProof(j componentJob, p signedComponentPackage) error {
	_, proofPath, ok := managedCorePin(j.Component)
	if !ok || j.PackageID != p.Digest {
		return errors.New("invalid component install proof")
	}
	if e := c.verifyCorePin(j.Component, p.Manifest.SHA256); e != nil {
		return e
	}
	return store.AtomicJSON(c.path(proofPath), componentInstalledProof{JobID: j.ID, PackageID: j.PackageID, Manifest: p.Raw, Signature: p.Signature})
}

// ReadQualifiedXrayDigest is the dynamic read-only provider for the running
// panel executor. It never trusts a changed pin alone: changed pins require
// the exact signed committed component proof. No command/network activity.
func ReadQualifiedXrayDigest(permit *migrate.RuntimePermit, initialDigest string) (string, error) {
	if permit != nil && permit.OperatorTrial() {
		return readOperatorPinnedCoreDigest(permit, "xray", initialDigest)
	}
	if !migrate.ProductionAllowed() {
		return "", migrate.ErrProductionLocked
	}
	c := &NativeComponentController{Root: "/", Permit: permit}
	return c.readQualifiedCoreDigest("xray", initialDigest)
}
func (c *NativeComponentController) readQualifiedCoreDigest(component, initialDigest string) (string, error) {
	_, proofPath, ok := managedCorePin(component)
	if !ok {
		return "", errors.New("component digest unavailable")
	}
	if e := c.guard(); e != nil {
		return "", e
	}
	if !updateHex(initialDigest, 32) {
		return "", errors.New("initial component identity unavailable")
	}
	for _, p := range []string{componentMaintenancePath, componentJournalPath} {
		if _, e := os.Lstat(c.path(p)); e == nil || !os.IsNotExist(e) {
			return "", errors.New("component maintenance pending")
		}
	}
	pin, e := c.readCorePin(component)
	if e != nil {
		return "", e
	}
	digest := strings.TrimSpace(string(pin.Raw))
	if digest == initialDigest {
		return digest, nil
	}
	proofRaw, e := c.read(c.path(proofPath), 128<<10, true)
	if e != nil {
		return "", errors.New("changed component digest has no signed committed proof")
	}
	var proof componentInstalledProof
	if json.Unmarshal(proofRaw, &proof) != nil || !updateHex(proof.JobID, 16) || !updateHex(proof.PackageID, 32) {
		return "", errors.New("component install proof malformed")
	}
	canonical, e := json.Marshal(proof)
	if e != nil || !bytes.Equal(bytes.TrimSpace(proofRaw), canonical) {
		return "", errors.New("component install proof not canonical")
	}
	key, e := c.read(c.path(migrate.ReleasePublicKeyPath), ed25519.PublicKeySize, false)
	if e != nil || len(key) != ed25519.PublicKeySize || len(proof.Signature) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(key), proof.Manifest, proof.Signature) {
		return "", errors.New("component install proof signature rejected")
	}
	hash := sha256.Sum256(proof.Manifest)
	if hex.EncodeToString(hash[:]) != proof.PackageID {
		return "", errors.New("component package proof mismatch")
	}
	var m ComponentManifest
	if json.Unmarshal(proof.Manifest, &m) != nil || m.Format != 1 || m.Component != component || !validComponentTag(m.Tag) || !componentVersionRE.MatchString(m.Version) || safeVersion(m.Version) != safeVersion(m.Tag) || m.Prerelease && component != "openflux" || m.SHA256 != digest || m.Size <= 0 || m.Size > componentMaxBinary {
		return "", errors.New("component install manifest mismatch")
	}
	raw, e := json.Marshal(m)
	if e != nil || !bytes.Equal(raw, proof.Manifest) {
		return "", errors.New("component install manifest not canonical")
	}
	return digest, nil // LinuxExecutor separately verifies actual binary digest on every use.
}

// During a local trial, only the already verified startup pin is permitted.
// A changed pin or component maintenance marker blocks the operation rather
// than consuming an independent installation proof or adopting a new binary.
func readOperatorPinnedCoreDigest(permit *migrate.RuntimePermit, component, initial string) (string, error) {
	if e := runtimeAuthorityAvailable(permit); e != nil {
		return "", e
	}
	if !permit.OperatorTrial() || !validCoreDigest(initial) {
		return "", errors.New("operator initial core digest unavailable")
	}
	pin, _, ok := managedCorePin(component)
	if !ok {
		return "", errors.New("operator core pin unavailable")
	}
	for _, path := range []string{componentMaintenancePath, componentJournalPath} {
		if _, e := os.Lstat(path); !os.IsNotExist(e) {
			return "", errors.New("component maintenance pending")
		}
	}
	raw, _, e := runtimeOwned(pin, 128, 0600, false)
	if e != nil {
		return "", e
	}
	digest, e := parseRuntimeDigest(raw)
	if e != nil || digest != initial {
		return "", errors.New("operator trial core pin changed")
	}
	return digest, nil
}

// Existing Xray callers use these narrowly typed wrappers.
func (c *NativeComponentController) verifyXrayPin(digest string) error {
	return c.verifyCorePin("xray", digest)
}
func (c *NativeComponentController) readQualifiedXrayDigest(initialDigest string) (string, error) {
	return c.readQualifiedCoreDigest("xray", initialDigest)
}
func ReadQualifiedOpenFluxDigest(permit *migrate.RuntimePermit, initialDigest string) (string, error) {
	if permit != nil && permit.OperatorTrial() {
		return readOperatorPinnedCoreDigest(permit, "openflux", initialDigest)
	}
	if !migrate.ProductionAllowed() {
		return "", migrate.ErrProductionLocked
	}
	c := &NativeComponentController{Root: "/", Permit: permit}
	return c.readQualifiedCoreDigest("openflux", initialDigest)
}
