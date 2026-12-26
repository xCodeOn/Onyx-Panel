package protocols

import (
	"context"
	"fmt"
	"math"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/encoding/protowire"
)

// Minimal independently implemented wire messages for the public V2Ray
// QueryStats interface used by sing-box. No upstream GPL Go source is linked
// or copied into the panel. Uses standard protobuf wire format only.
type tuicQueryRequest struct {
	Patterns      []string
	Reset, Regexp bool
}
type tuicStat struct {
	Name  string
	Value int64
}
type tuicQueryResponse struct{ Stats []tuicStat }
type tuicStatsCodec struct{}

func (tuicStatsCodec) Name() string { return "proto" }
func appendWireString(b []byte, tag protowire.Number, s string) []byte {
	return protowire.AppendString(protowire.AppendTag(b, tag, protowire.BytesType), s)
}
func appendWireInt(b []byte, tag protowire.Number, n uint64) []byte {
	return protowire.AppendVarint(protowire.AppendTag(b, tag, protowire.VarintType), n)
}
func (tuicStatsCodec) Marshal(v any) ([]byte, error) {
	b := []byte{}
	switch x := v.(type) {
	case *tuicQueryRequest:
		if x.Reset {
			b = appendWireInt(b, 2, 1)
		}
		for _, p := range x.Patterns {
			b = appendWireString(b, 3, p)
		}
		if x.Regexp {
			b = appendWireInt(b, 4, 1)
		}
	case *tuicQueryResponse:
		for _, s := range x.Stats {
			row := appendWireString(nil, 1, s.Name)
			row = appendWireInt(row, 2, uint64(s.Value))
			b = protowire.AppendBytes(protowire.AppendTag(b, 1, protowire.BytesType), row)
		}
	default:
		return nil, fmt.Errorf("unsupported stats wire message")
	}
	return b, nil
}
func walkWire(b []byte, fn func(protowire.Number, protowire.Type, []byte) error) error {
	for len(b) > 0 {
		number, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return protowire.ParseError(n)
		}
		b = b[n:]
		size := protowire.ConsumeFieldValue(number, typ, b)
		if size < 0 {
			return protowire.ParseError(size)
		}
		if e := fn(number, typ, b[:size]); e != nil {
			return e
		}
		b = b[size:]
	}
	return nil
}
func wireString(typ protowire.Type, b []byte) (string, error) {
	if typ != protowire.BytesType {
		return "", fmt.Errorf("invalid stats string field")
	}
	s, n := protowire.ConsumeString(b)
	if n < 0 {
		return "", protowire.ParseError(n)
	}
	return s, nil
}
func wireInt(typ protowire.Type, b []byte) (uint64, error) {
	if typ != protowire.VarintType {
		return 0, fmt.Errorf("invalid stats integer field")
	}
	v, n := protowire.ConsumeVarint(b)
	if n < 0 {
		return 0, protowire.ParseError(n)
	}
	return v, nil
}
func (tuicStatsCodec) Unmarshal(b []byte, v any) error {
	switch x := v.(type) {
	case *tuicQueryRequest:
		*x = tuicQueryRequest{}
		return walkWire(b, func(n protowire.Number, t protowire.Type, data []byte) error {
			switch n {
			case 1, 3:
				s, e := wireString(t, data)
				if e != nil {
					return e
				}
				if s != "" {
					x.Patterns = append(x.Patterns, s)
				}
			case 2, 4:
				i, e := wireInt(t, data)
				if e != nil {
					return e
				}
				if n == 2 {
					x.Reset = i != 0
				} else {
					x.Regexp = i != 0
				}
			}
			return nil
		})
	case *tuicQueryResponse:
		*x = tuicQueryResponse{}
		return walkWire(b, func(n protowire.Number, t protowire.Type, data []byte) error {
			if n != 1 {
				return nil
			}
			if t != protowire.BytesType {
				return fmt.Errorf("invalid stats row")
			}
			row, size := protowire.ConsumeBytes(data)
			if size < 0 {
				return protowire.ParseError(size)
			}
			if len(x.Stats) >= 4096 {
				return fmt.Errorf("too many stats counters")
			}
			s := tuicStat{}
			e := walkWire(row, func(field protowire.Number, typ protowire.Type, v []byte) error {
				switch field {
				case 1:
					name, e := wireString(typ, v)
					if e != nil {
						return e
					}
					if len(name) > 1024 {
						return fmt.Errorf("oversized stats counter name")
					}
					s.Name = name
				case 2: // value is signed int64 on the wire
					i, e := wireInt(typ, v)
					if e != nil {
						return e
					}
					if i > math.MaxInt64 {
						return fmt.Errorf("invalid negative stats counter")
					}
					s.Value = int64(i)
				}
				return nil
			})
			if e != nil {
				return e
			}
			x.Stats = append(x.Stats, s)
			return nil
		})
	default:
		return fmt.Errorf("unsupported stats wire message")
	}
}

func validatedTUICStatsAddress(address string) (string, error) {
	addr, e := netip.ParseAddrPort(address)
	if e != nil || !addr.Addr().IsLoopback() || addr.Port() == 0 {
		return "", fmt.Errorf("TUIC stats endpoint must be numeric loopback with nonzero port")
	}
	return addr.String(), nil
}

// QueryTUICStats issues a read-only QueryStats call on a numeric loopback
// address. The custom dialer cannot follow DNS, HTTP proxies or user input
// beyond this verified local endpoint. No listener is created by the client.
func QueryTUICStats(ctx context.Context, address string, list []Object) (Object, error) {
	address, e := validatedTUICStatsAddress(address)
	if e != nil {
		return nil, e
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, e := grpc.NewClient("passthrough:///"+address, grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return dialer.DialContext(ctx, "tcp", address) }), grpc.WithDisableRetry(), grpc.WithDefaultCallOptions(grpc.ForceCodec(tuicStatsCodec{}), grpc.MaxCallRecvMsgSize(1<<20)))
	if e != nil {
		return nil, e
	}
	defer conn.Close()
	request := &tuicQueryRequest{Patterns: []string{"user>>>panel:"}, Reset: false}
	response := &tuicQueryResponse{}
	e = conn.Invoke(ctx, "/"+TUICStatsService+"/QueryStats", request, response)
	if e != nil {
		return nil, e
	}
	rows := []Object{}
	for _, stat := range response.Stats {
		rows = append(rows, Object{"name": stat.Name, "value": stat.Value})
	}
	return ParseTUICStats(list, Object{"stat": rows})
}
func counter64(v any) (int64, error) {
	switch x := v.(type) {
	case nil:
		return 0, nil
	case int:
		if x >= 0 {
			return int64(x), nil
		}
	case int64:
		if x >= 0 {
			return x, nil
		}
	default:
		n, e := integer(v)
		if e == nil && n >= 0 {
			return int64(n), nil
		}
	}
	return 0, fmt.Errorf("invalid negative or out-of-range TUIC traffic counter")
}

// MergeTUICStats updates the original traffic.json schema. The caller must
// provide a durable generation identity (e.g. systemd InvocationID) for an
// active core, so a new process whose raw counters already exceed the old
// generation is still accounted for correctly. A missing sample or direction
// never becomes zero. A same-generation counter regression is accounted for
// as an explicit reset and recorded (the API itself is never reset by us).
func MergeTUICStats(traffic, current Object, list []Object, generation string, active bool, now time.Time) (Object, error) {
	if active && (strings.TrimSpace(generation) == "" || len(generation) > 256 || !validLine(generation)) {
		return nil, fmt.Errorf("active TUIC accounting requires a generation identity")
	}
	next, e := clone(traffic)
	if e != nil {
		return nil, e
	}
	for _, u := range list {
		if str(u["protocol"]) != "tuic" {
			continue
		}
		id := str(u["id"])
		if !renderUID.MatchString(id) {
			return nil, fmt.Errorf("invalid TUIC profile ID")
		}
		entry, ok := object(next[id])
		if !ok {
			entry = Object{"up": 0, "down": 0, "raw_up": 0, "raw_down": 0, "last_change": 0}
			next[id] = entry
		}
		if !active {
			entry["service_active"] = false
			entry["protocol"] = "tuic"
			continue
		}
		raw, _ := object(current[id])
		changed, observed := false, false
		for _, dir := range []string{"up", "down"} {
			rv, exists := raw[dir]
			if !exists {
				continue
			}
			observed = true
			n, e := counter64(rv)
			if e != nil {
				return nil, e
			}
			prev, e := counter64(entry["raw_"+dir])
			if e != nil {
				return nil, e
			}
			total, e := counter64(entry[dir])
			if e != nil {
				return nil, e
			}
			oldGen := str(entry["tuic_generation_"+dir])
			delta := n
			if oldGen == generation && n >= prev {
				delta = n - prev
			} else if oldGen == generation && n < prev {
				resets, e := counter64(entry["tuic_counter_resets"])
				if e != nil {
					return nil, e
				}
				if resets == math.MaxInt64 {
					return nil, fmt.Errorf("TUIC reset counter overflow")
				}
				entry["tuic_counter_resets"] = resets + 1
			}
			if delta > math.MaxInt64-total {
				return nil, fmt.Errorf("TUIC traffic counter overflow")
			}
			entry[dir] = total + delta
			entry["raw_"+dir] = n
			entry["tuic_generation_"+dir] = generation
			if delta > 0 {
				changed = true
			}
		}
		if changed {
			entry["last_change"] = now.Unix()
		}
		if observed {
			entry["updated_at"] = now.Unix()
		}
		entry["service_active"] = truth(value(u, "enabled", true))
		entry["protocol"] = "tuic"
	}
	return next, nil
}

// CollectTUICStats shares the legacy traffic.lock with the original manager.
// Query and atomic update happen in one critical section. An unavailable
// active API returns an error and does not change any stored traffic value.
func CollectTUICStats(ctx context.Context, trafficPath, address string, list []Object, generation string, active bool, now time.Time) error {
	if trafficPath == "" {
		return fmt.Errorf("traffic state path required")
	}
	lock := filepath.Join(filepath.Dir(trafficPath), "traffic.lock")
	return store.WithLock(lock, func() error {
		previous, e := store.ReadOrEmpty(trafficPath)
		if e != nil {
			return e
		}
		raw := Object{}
		if active {
			raw, e = QueryTUICStats(ctx, address, list)
			if e != nil {
				return e
			}
		}
		next, e := MergeTUICStats(previous, raw, list, generation, active, now)
		if e != nil {
			return e
		}
		return store.AtomicJSON(trafficPath, next)
	})
}
