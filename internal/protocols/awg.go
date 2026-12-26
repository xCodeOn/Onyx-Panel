package protocols

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

const AWG20MTU = 1280
const AWG31MTU = 1100
const AWGPortFirst = 52000
const AWGPortLast = 52999
const AWGProfileSchema = 2

var awgID = regexp.MustCompile("^[a-f0-9]{16}$")
var awgOrder = []string{"Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4", "I1", "I2", "I3", "I4", "I5", "HeaderProtectionKey", "ContentPaddingAddition", "RekeyAfterTime", "RekeyTimeout", "RejectAfterTime", "KeepaliveTimeout", "MaxHandshakeAttempts", "RandomTrailers", "DisableCookies"}

func awgProtocol(v any) bool { return str(v) == "awg20" || str(v) == "awg31" }
func AWGMTU(user Object) int {
	if str(user["protocol"]) == "awg31" {
		return AWG31MTU
	}
	return AWG20MTU
}
func AWGInterface(uid string) (string, error) {
	if !awgID.MatchString(uid) {
		return "", fmt.Errorf("Invalid AWG profile id")
	}
	return "wa" + uid[:11], nil
}
func AWGServiceFor(user Object) string {
	if awgProtocol(user["protocol"]) {
		return "onyx-panel-awg@" + str(user["id"]) + ".service"
	}
	return ""
}

// AWGAllocatePort is a pure allocator; the caller must gather occupied UDP
// ports and serialize allocation against other profile mutations.
func AWGAllocatePort(profiles []Object, occupied []int) (int, error) {
	used := map[int]bool{}
	for _, p := range occupied {
		used[p] = true
	}
	for _, u := range profiles {
		if awgProtocol(u["protocol"]) {
			n, e := integer(value(u, "backend_port", 0))
			if e != nil {
				return 0, e
			}
			used[n] = true
		}
	}
	for p := AWGPortFirst; p <= AWGPortLast; p++ {
		if !used[p] {
			return p, nil
		}
	}
	return 0, fmt.Errorf("No free UDP port is available for AWG")
}
func AWGAllocateNetwork(profiles []Object) (string, error) {
	used := map[string]bool{}
	for _, u := range profiles {
		if awgProtocol(u["protocol"]) {
			used[str(u["awg_network"])] = true
		}
	}
	for i := 80; i < 84; i++ {
		for j := 1; j < 255; j++ {
			p := fmt.Sprintf("10.%d.%d.0/30", i, j)
			if !used[p] {
				return p, nil
			}
		}
	}
	return "", fmt.Errorf("No free AWG address block is available")
}
func validLine(v any) bool {
	return strings.IndexFunc(stringValue(v), func(r rune) bool { return r < 32 || r == 127 }) < 0
}
func AWGValidateUser(user Object) error {
	p := str(user["protocol"])
	if !awgProtocol(p) {
		return fmt.Errorf("Unsupported AWG protocol")
	}
	uid := str(user["id"])
	iface, err := AWGInterface(uid)
	if err != nil {
		return err
	}
	for _, k := range []string{"secret", "public_key", "preshared_key", "server_private_key", "server_public_key", "address", "server_address", "awg_network", "awg_interface", "awg_parameters"} {
		if !truth(user[k]) {
			return fmt.Errorf("AWG profile is incomplete: %s", k)
		}
		if k != "awg_parameters" && !validLine(user[k]) {
			return fmt.Errorf("Invalid AWG profile value: %s", k)
		}
	}
	if str(user["awg_interface"]) != iface {
		return fmt.Errorf("Invalid AWG interface name")
	}
	schema, e := integer(user["awg_schema"])
	if e != nil || schema != AWGProfileSchema {
		return fmt.Errorf("Outdated AWG profile schema")
	}
	port, e := integer(value(user, "backend_port", 0))
	if e != nil || port < AWGPortFirst || port > AWGPortLast {
		return fmt.Errorf("Invalid AWG UDP port")
	}
	params, ok := object(user["awg_parameters"])
	if !ok {
		return fmt.Errorf("Invalid AWG obfuscation parameters")
	}
	vals := map[string]int{}
	for _, k := range []string{"Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4"} {
		n, e := integer(params[k])
		if e != nil {
			return fmt.Errorf("Invalid AWG obfuscation parameters")
		}
		vals[k] = n
	}
	if vals["Jc"] < 3 || vals["Jc"] > 6 || vals["Jmin"] < 40 || vals["Jmin"] > vals["Jmax"] || vals["Jmax"] > 339 || vals["S3"] < 12 || vals["S3"] > 55 || vals["S4"] < 12 || vals["S4"] > 27 || vals["S1"]+56 == vals["S2"] {
		return fmt.Errorf("Invalid AWG obfuscation parameters")
	}
	headers := map[int]bool{}
	for _, k := range []string{"H1", "H2", "H3", "H4"} {
		headers[vals[k]] = true
	}
	if len(headers) != 4 {
		return fmt.Errorf("Invalid AWG obfuscation parameters")
	}
	for _, k := range awgOrder {
		if v, ok := params[k]; ok && !validLine(v) {
			return fmt.Errorf("Invalid AWG obfuscation parameters")
		}
	}
	if p == "awg31" {
		if params["RandomTrailers"] != "on" || params["DisableCookies"] != "on" {
			return fmt.Errorf("Incomplete AWG 3.1 protection settings")
		}
		if !strings.HasPrefix(str(params["I1"]), "<r ") {
			return fmt.Errorf("Invalid AWG 3.1 signature packet")
		}
	}
	return nil
}
func awgParameterLines(params Object) []string {
	lines := []string{}
	for _, k := range awgOrder {
		if v, ok := params[k]; ok {
			lines = append(lines, k+" = "+stringValue(v))
		}
	}
	return lines
}

// AWGServerConfig serializes the profile; it does not write or activate it.
func AWGServerConfig(user Object) (string, error) {
	if e := AWGValidateUser(user); e != nil {
		return "", e
	}
	address, e := netip.ParsePrefix(str(user["address"]))
	if e != nil {
		return "", e
	}
	port, _ := integer(user["backend_port"])
	params, _ := object(user["awg_parameters"])
	lines := []string{"[Interface]", "PrivateKey = " + str(user["server_private_key"]), fmt.Sprintf("ListenPort = %d", port)}
	lines = append(lines, awgParameterLines(params)...)
	lines = append(lines, "", "[Peer]", "PublicKey = "+str(user["public_key"]), "PresharedKey = "+str(user["preshared_key"]), "AllowedIPs = "+address.Addr().String()+"/32", "")
	return strings.Join(lines, "\n"), nil
}

// AWGClientDNS computes DNS choice given known adblock state (no external calls).
func AWGClientDNS(user Object, adblockEnabled bool) string {
	if adblockEnabled {
		if addr, e := netip.ParseAddr(strings.SplitN(str(user["server_address"]), "/", 2)[0]); e == nil {
			return addr.String()
		}
	}
	return "1.1.1.1, 1.0.0.1"
}
func AWGClientConfig(user Object, endpoint, name, dns string) (string, error) {
	if e := AWGValidateUser(user); e != nil {
		return "", e
	}
	if name == "" {
		name = "AWG"
	}
	if dns == "" {
		dns = AWGClientDNS(user, false)
	}
	if !validLine(name) || !validLine(endpoint) || !validLine(dns) {
		return "", fmt.Errorf("Invalid AWG client configuration")
	}
	port, _ := integer(user["backend_port"])
	params, _ := object(user["awg_parameters"])
	lines := []string{"# " + name, "[Interface]", "PrivateKey = " + str(user["secret"]), "Address = " + str(user["address"]), "DNS = " + dns, fmt.Sprintf("MTU = %d", AWGMTU(user))}
	lines = append(lines, awgParameterLines(params)...)
	lines = append(lines, "", "[Peer]", "PublicKey = "+str(user["server_public_key"]), "PresharedKey = "+str(user["preshared_key"]), fmt.Sprintf("Endpoint = %s:%d", endpoint, port), "AllowedIPs = 0.0.0.0/0", "PersistentKeepalive = 25", "")
	return strings.Join(lines, "\n"), nil
}

// AWGParseTraffic consumes known command output without starting a subprocess.
func AWGParseTraffic(users []Object, dump string) Object {
	byKey := map[string]string{}
	for _, u := range users {
		if awgProtocol(u["protocol"]) && truth(u["public_key"]) {
			byKey[str(u["public_key"])] = str(u["id"])
		}
	}
	result := Object{}
	for _, line := range strings.Split(dump, "\n") {
		cols := strings.Split(line, "\t")
		if len(cols) < 9 {
			continue
		}
		id, ok := byKey[cols[1]]
		if !ok {
			continue
		}
		up, e := strconv.ParseInt(cols[6], 10, 64)
		down, f := strconv.ParseInt(cols[7], 10, 64)
		if e == nil && f == nil {
			result[id] = Object{"up": up, "down": down}
		}
	}
	return result
}

// AWGPublicKey computes a WireGuard-compatible public key from a valid
// base64-encoded 32-byte private key without invoking the external tool.
func AWGPublicKey(private string) (string, error) {
	b, e := base64.StdEncoding.DecodeString(private)
	if e != nil || len(b) != 32 {
		return "", fmt.Errorf("AWG generated an invalid key")
	}
	p, e := ecdh.X25519().NewPrivateKey(b)
	if e != nil {
		return "", e
	}
	return base64.StdEncoding.EncodeToString(p.PublicKey().Bytes()), nil
}

// AWGParameters generates a bounded fingerprint with the same constraints as
// the legacy code using the platform cryptographic random source.
func AWGParameters(protocol string) (Object, error) {
	if !awgProtocol(protocol) {
		return nil, fmt.Errorf("Unsupported AWG protocol")
	}
	var err error
	ri := func(lo, hi int) int {
		if err != nil {
			return lo
		}
		v, e := randomInt(lo, hi)
		if e != nil {
			err = e
		}
		return v
	}
	hLow := 5
	hBand := (2147483647 - hLow + 1) / 4
	headers := make([]int, 4)
	for i := range headers {
		headers[i] = ri(hLow+i*hBand, hLow+(i+1)*hBand-1)
	}
	jmin := ri(40, 89)
	s1, s2 := ri(15, 150), ri(15, 150)
	for err == nil && s1+56 == s2 {
		s2 = ri(15, 150)
	}
	p := Object{"Jc": ri(3, 6), "Jmin": jmin, "Jmax": jmin + ri(50, 250), "S1": s1, "S2": s2, "S3": ri(12, 55), "S4": ri(12, 27), "H1": headers[0], "H2": headers[1], "H3": headers[2], "H4": headers[3]}
	if err != nil {
		return nil, err
	}
	if protocol == "awg31" {
		cpLow := ri(8, 24)
		rekeyLow := ri(100, 120)
		rekeyHigh := rekeyLow + ri(10, 40)
		rejectLow := rekeyHigh + ri(30, 60)
		timeoutLow := ri(3, 6)
		keepaliveLow := ri(8, 12)
		attemptsLow := ri(15, 25)
		p["I1"] = fmt.Sprintf("<r %d>", ri(32, 256))
		key, e := randomKey(base64.StdEncoding)
		if e != nil {
			return nil, e
		}
		p["HeaderProtectionKey"] = key
		p["ContentPaddingAddition"] = fmt.Sprintf("%d-%d", cpLow, cpLow+ri(8, 40))
		p["RekeyAfterTime"] = fmt.Sprintf("%d-%d", rekeyLow, rekeyHigh)
		p["RekeyTimeout"] = fmt.Sprintf("%d-%d", timeoutLow, timeoutLow+ri(1, 4))
		p["RejectAfterTime"] = fmt.Sprintf("%d-%d", rejectLow, rejectLow+ri(30, 90))
		p["KeepaliveTimeout"] = fmt.Sprintf("%d-%d", keepaliveLow, keepaliveLow+ri(2, 8))
		p["MaxHandshakeAttempts"] = fmt.Sprintf("%d-%d", attemptsLow, attemptsLow+ri(5, 25))
		p["RandomTrailers"] = "on"
		p["DisableCookies"] = "on"
	}
	if err != nil {
		return nil, err
	}
	return p, nil
}
func uniqueAWGParameters(protocol string, users []Object) (Object, error) {
	existing := map[string]bool{}
	for _, u := range users {
		if awgProtocol(u["protocol"]) {
			p, e := json.Marshal(value(u, "awg_parameters", Object{}))
			if e != nil {
				return nil, e
			}
			existing[string(p)] = true
		}
	}
	for attempts := 0; attempts < 128; attempts++ {
		p, e := AWGParameters(protocol)
		if e != nil {
			return nil, e
		}
		b, e := json.Marshal(p)
		if e != nil {
			return nil, e
		}
		if !existing[string(b)] {
			return p, nil
		}
	}
	return nil, fmt.Errorf("Cannot allocate unique AWG fingerprint")
}

// AWGNewUser returns independent-profile fields to merge into the caller's
// user record. Existing accounts and occupied ports are supplied explicitly.
func AWGNewUser(protocol string, users []Object, uid string, occupied []int) (Object, error) {
	if !awgProtocol(protocol) {
		return nil, fmt.Errorf("Unsupported AWG protocol")
	}
	iface, e := AWGInterface(uid)
	if e != nil {
		return nil, e
	}
	network, e := AWGAllocateNetwork(users)
	if e != nil {
		return nil, e
	}
	port, e := AWGAllocatePort(users, occupied)
	if e != nil {
		return nil, e
	}
	prefix, e := netip.ParsePrefix(network)
	if e != nil {
		return nil, e
	}
	serverAddress := prefix.Addr().Next()
	clientAddress := serverAddress.Next()
	clientPrivate, clientPublic, e := keypair(base64.StdEncoding)
	if e != nil {
		return nil, e
	}
	serverPrivate, serverPublic, e := keypair(base64.StdEncoding)
	if e != nil {
		return nil, e
	}
	psk, e := randomKey(base64.StdEncoding)
	if e != nil {
		return nil, e
	}
	p, e := uniqueAWGParameters(protocol, users)
	if e != nil {
		return nil, e
	}
	fields := Object{"secret": clientPrivate, "public_key": clientPublic, "preshared_key": psk, "server_private_key": serverPrivate, "server_public_key": serverPublic, "backend_port": port, "awg_network": network, "address": clientAddress.String() + "/32", "server_address": serverAddress.String() + "/30", "awg_interface": iface, "awg_parameters": p, "awg_schema": AWGProfileSchema}
	return fields, nil
}

// AWGUpgradeUsers performs a transactional copy-on-write version of the legacy
// independent-profile migration. The caller must commit it and apply service
// changes separately; occupied UDP ports come from the deployment adapter.
func AWGUpgradeUsers(users []Object, occupied []int) ([]Object, bool, error) {
	out := make([]Object, 0, len(users))
	for _, u := range users {
		c, e := clone(u)
		if e != nil {
			return nil, false, e
		}
		out = append(out, c)
	}
	changed := false
	required := []string{"secret", "public_key", "preshared_key", "server_private_key", "server_public_key", "backend_port", "awg_network", "address", "server_address", "awg_interface", "awg_parameters"}
	for i, user := range out {
		if !awgProtocol(user["protocol"]) {
			continue
		}
		complete := true
		for _, k := range required {
			if !truth(user[k]) {
				complete = false
				break
			}
		}
		port, e := integer(value(user, "backend_port", 0))
		iface, f := AWGInterface(str(user["id"]))
		if complete && e == nil && f == nil && port >= AWGPortFirst && port <= AWGPortLast && same(user, "awg_interface", iface) {
			schema, e := integer(user["awg_schema"])
			if e != nil || schema != AWGProfileSchema {
				others := make([]Object, 0, len(out)-1)
				others = append(others, out[:i]...)
				others = append(others, out[i+1:]...)
				p, e := uniqueAWGParameters(str(user["protocol"]), others)
				if e != nil {
					return nil, false, e
				}
				user["awg_parameters"] = p
				user["awg_schema"] = AWGProfileSchema
				changed = true
			}
			continue
		}
		fresh, e := AWGNewUser(str(user["protocol"]), out, str(user["id"]), occupied)
		if e != nil {
			return nil, false, e
		}
		legacyKey := map[string]bool{"secret": true, "public_key": true, "preshared_key": true, "server_private_key": true, "server_public_key": true, "backend_port": true, "address": true, "server_address": true}
		for k := range user {
			if strings.HasPrefix(k, "awg_") || legacyKey[k] {
				delete(user, k)
			}
		}
		for k, v := range fresh {
			user[k] = v
		}
		changed = true
	}
	return out, changed, nil
}
