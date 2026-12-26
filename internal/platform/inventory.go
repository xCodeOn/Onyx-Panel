package platform

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/xCodeOn/Onyx-Panel/next/internal/diagnostics"
)

// ReadPortInventory reads bounded kernel socket tables, including all bound
// UDP sockets; absence of one IPv4 table is an error, IPv6 may be unsupported.
// This is read-only and can also be exercised with a private /proc fixture.
func ReadPortInventory(proc string) (tcp, udp []int, err error) {
	if !filepath.IsAbs(proc) || filepath.Clean(proc) != proc {
		return nil, nil, errors.New("explicit proc directory required")
	}
	seenTCP, seenUDP := map[int]bool{}, map[int]bool{}
	for _, name := range []string{"tcp", "tcp6", "udp", "udp6"} {
		path := filepath.Join(proc, "net", name)
		raw, e := readBoundedProc(path)
		if e != nil {
			if os.IsNotExist(e) && strings.HasSuffix(name, "6") {
				continue
			}
			return nil, nil, errors.New("kernel port inventory unavailable")
		}
		if strings.HasPrefix(name, "tcp") {
			ports, e := diagnostics.ProcListening(string(raw), true)
			if e != nil {
				return nil, nil, e
			}
			for _, p := range ports {
				if p > 0 {
					seenTCP[p] = true
				}
			}
		} else {
			// UDP sockets with a remote endpoint remain bound locally and can conflict.
			lines := strings.Split(string(raw), "\n")
			if len(lines) == 0 || !strings.Contains(lines[0], "local_address") {
				return nil, nil, errors.New("invalid UDP socket table")
			}
			for _, line := range lines[1:] {
				fields := strings.Fields(line)
				if len(fields) == 0 {
					continue
				}
				if len(fields) < 4 {
					return nil, nil, errors.New("invalid UDP socket row")
				}
				_, port, ok := strings.Cut(fields[1], ":")
				n, e := strconv.ParseUint(port, 16, 16)
				if !ok || e != nil {
					return nil, nil, errors.New("invalid UDP local port")
				}
				if n != 0 {
					seenUDP[int(n)] = true
				}
			}
		}
	}
	for p := range seenTCP {
		tcp = append(tcp, p)
	}
	for p := range seenUDP {
		udp = append(udp, p)
	}
	sort.Ints(tcp)
	sort.Ints(udp)
	return tcp, udp, nil
}
func readBoundedProc(path string) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, (8<<20)+1))
	if e != nil || len(b) > 8<<20 {
		return nil, errors.New("kernel inventory exceeds bound")
	}
	return b, nil
}

// DefaultIPv4Interface chooses the lowest-metric active kernel default route;
// equal-metric competing interfaces are ambiguous and fail closed. No packet
// is sent to infer the route.
func DefaultIPv4Interface(proc string) (string, error) {
	if !filepath.IsAbs(proc) || filepath.Clean(proc) != proc {
		return "", errors.New("explicit proc directory required")
	}
	raw, e := readBoundedProc(filepath.Join(proc, "net/route"))
	if e != nil {
		return "", e
	}
	lines := strings.Split(string(raw), "\n")
	if len(lines) == 0 || !strings.Contains(lines[0], "Destination") {
		return "", errors.New("invalid route table")
	}
	best := ""
	metric := int64(1<<63 - 1)
	ambiguous := false
	for _, line := range lines[1:] {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) < 8 {
			return "", errors.New("invalid route row")
		}
		if f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		flags, e := strconv.ParseUint(f[3], 16, 32)
		m, me := strconv.ParseInt(f[6], 10, 64)
		if e != nil || me != nil || m < 0 || !genericIfaceRE.MatchString(f[0]) {
			return "", errors.New("invalid default route")
		}
		if flags&1 == 0 || f[0] == "lo" {
			continue
		}
		if m < metric {
			best, metric, ambiguous = f[0], m, false
		} else if m == metric && best != f[0] {
			ambiguous = true
		}
	}
	if best == "" || ambiguous {
		return "", errors.New("unambiguous IPv4 default interface required")
	}
	return best, nil
}
