package hosthelpers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"io"
	"net/netip"
	"os"
	"strconv"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
)

type AWGMetadata struct {
	Address   string `json:"address"`
	Interface string `json:"interface"`
	MTU       int    `json:"mtu"`
}
type AWGRuntime interface {
	CommandRunner
	InterfaceReady(context.Context, string) (bool, error)
	Wait(context.Context, time.Duration) error
}
type AWG struct {
	permit  *migrate.RuntimePermit
	Root    string
	Runtime AWGRuntime
}

func (a AWG) metadata(uid string) (AWGMetadata, string, error) {
	var m AWGMetadata
	iface, e := protocols.AWGInterface(uid)
	if e != nil {
		return m, "", e
	}
	if e = helperRoot(a.Root, a.permit); e != nil {
		return m, "", e
	}
	p, e := rooted(a.Root, "etc/onyx-panel/awg/"+uid+".json")
	if e != nil {
		return m, "", e
	}
	b, _, e := readRegular(p, 64<<10, true)
	if e != nil {
		return m, "", e
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if e = dec.Decode(&m); e != nil {
		return m, "", errors.New("invalid AWG metadata")
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return m, "", errors.New("trailing AWG metadata")
	}
	address, e := netip.ParsePrefix(m.Address)
	if e != nil || !address.Addr().Is4() || address.Bits() != 30 || m.Interface != iface || m.MTU < 1024 || m.MTU > 1420 {
		return m, "", errors.New("invalid AWG interface/address/MTU")
	}
	conf, e := rooted(a.Root, "etc/onyx-panel/awg/"+uid+".conf")
	if e != nil {
		return m, "", e
	}
	content, _, e := readRegular(conf, 64<<10, true)
	if e != nil || len(content) == 0 {
		return m, "", errors.New("invalid private AWG config")
	}
	return m, conf, nil
}
func (a AWG) Run(ctx context.Context, uid string) error {
	if a.Runtime == nil {
		return errors.New("explicit fixture AWG runtime required")
	}
	m, _, e := a.metadata(uid)
	if e != nil {
		return e
	}
	return a.Runtime.Foreground(ctx, Command{Executable: "/usr/local/bin/amneziawg-go", Args: []string{"-f", m.Interface}})
}
func (a AWG) Up(ctx context.Context, uid string) error {
	if a.Runtime == nil {
		return errors.New("explicit fixture AWG runtime required")
	}
	m, conf, e := a.metadata(uid)
	if e != nil {
		return e
	}
	ready := false
	for n := 0; n < 80; n++ {
		if e = ctx.Err(); e != nil {
			return e
		}
		ready, e = a.Runtime.InterfaceReady(ctx, m.Interface)
		if e != nil {
			return e
		}
		if ready {
			break
		}
		if e = a.Runtime.Wait(ctx, 100*time.Millisecond); e != nil {
			return e
		}
	}
	if !ready {
		return errors.New("AWG interface readiness timed out")
	}
	for _, c := range []Command{
		{"/usr/local/bin/awg", []string{"setconf", m.Interface, conf}},
		{"/usr/sbin/ip", []string{"address", "replace", m.Address, "dev", m.Interface}},
		{"/usr/sbin/ip", []string{"link", "set", "mtu", strconv.Itoa(m.MTU), "up", "dev", m.Interface}},
	} {
		if e = a.Runtime.Run(ctx, c); e != nil {
			return errors.New("AWG configuration step failed")
		}
	}
	return nil
}
func (a AWG) Down(ctx context.Context, uid string) error {
	if a.Runtime == nil {
		return errors.New("explicit fixture AWG runtime required")
	}
	if e := helperRoot(a.Root, a.permit); e != nil {
		return e
	}
	// Deterministic fallback preserves the original cleanup when metadata has
	// already been removed. Never accept a caller-provided interface name.
	iface, e := protocols.AWGInterface(uid)
	if e != nil {
		return e
	}
	if m, _, e := a.metadata(uid); e == nil {
		iface = m.Interface
	} else if !errors.Is(e, os.ErrNotExist) { /* exact ID-derived name remains safe */
	}
	ready, e := a.Runtime.InterfaceReady(ctx, iface)
	if e != nil {
		return e
	}
	if !ready {
		return nil
	}
	return a.Runtime.Run(ctx, Command{Executable: "/usr/sbin/ip", Args: []string{"link", "delete", iface}})
}
