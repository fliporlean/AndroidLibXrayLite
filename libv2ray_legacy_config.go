package libv2ray

import (
	"bytes"
	"encoding/json"
	"strings"
)

// The outbound format of a config written for the 26.11 core, rewritten into
// the one the 26.12 core accepts.
//
// Two things changed between them, and only two:
//
//   settings.vnext / settings.servers
//       The nested list is gone. The 26.12 parser refuses a config that
//       still carries one, by name, and wants the same fields directly in
//       "settings". The flat form is not new - the 26.11 parser already took
//       it - so what comes out of here is valid for both.
//
//   mux
//       The outbound-level object is ignored with a warning. Multiplexing
//       moved into the protocol, as "settings.multiplex", and only VLESS and
//       VMess have one.
//
// Everything else a config says passes through untouched. A config that uses
// neither is returned as the very string that came in, byte for byte, so a
// backend that already serves the flat form pays nothing and risks nothing.
//
// This runs where the config is about to be handed to the core, after any
// decryption, so the document it reads never leaves native code.

// upgradeLegacyConfig returns content in the form the 26.12 core accepts.
func upgradeLegacyConfig(content string) string {
	out, _ := upgradeLegacyConfigNotes(content)
	return out
}

// upgradeLegacyConfigNotes is upgradeLegacyConfig plus what it could not
// carry over exactly, one sentence each.
func upgradeLegacyConfigNotes(content string) (string, []string) {
	// Cheap exit: none of the three words, nothing to do.
	if !strings.Contains(content, `"vnext"`) &&
		!strings.Contains(content, `"servers"`) &&
		!strings.Contains(content, `"mux"`) {
		return content, nil
	}
	dec := json.NewDecoder(strings.NewReader(content))
	// Numbers stay as written. A port or a level that went through float64
	// would come back as 443 either way, but "1e3" and a 19-digit id would
	// not.
	dec.UseNumber()
	var root map[string]interface{}
	if err := dec.Decode(&root); err != nil {
		// Not a JSON object this can read - comments, most likely. The core
		// has its own reader for those and will say what is wrong better
		// than a second parser could.
		return content, nil
	}
	list, ok := root["outbounds"].([]interface{})
	if !ok {
		return content, nil
	}
	var notes []string
	changed := false
	for _, item := range list {
		ob, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		if legacyFlatten(ob, &notes) {
			changed = true
		}
		if legacyMux(ob, &notes) {
			changed = true
		}
	}
	if !changed {
		return content, notes
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(root); err != nil {
		return content, notes
	}
	return strings.TrimRight(buf.String(), "\n"), notes
}

func legacyProtocol(ob map[string]interface{}) string {
	p, _ := ob["protocol"].(string)
	return strings.ToLower(strings.TrimSpace(p))
}

func legacyTag(ob map[string]interface{}) string {
	t, _ := ob["tag"].(string)
	if t == "" {
		return legacyProtocol(ob)
	}
	return t
}

// legacyFlatten moves settings.vnext[0] / settings.servers[0] up into
// settings. Reports whether it changed anything.
func legacyFlatten(ob map[string]interface{}, notes *[]string) bool {
	settings, ok := ob["settings"].(map[string]interface{})
	if !ok {
		return false
	}
	var key string
	// Where the account fields live: beside the address, or one level down
	// in "users".
	var usersBelow bool
	switch legacyProtocol(ob) {
	case "vless", "vmess":
		key, usersBelow = "vnext", true
	case "socks", "http":
		key, usersBelow = "servers", true
	case "trojan", "shadowsocks":
		key, usersBelow = "servers", false
	default:
		return false
	}
	raw, present := settings[key]
	if !present {
		return false
	}
	// The key goes whatever it held: left in place, even empty, it is what
	// the 26.12 parser refuses on.
	delete(settings, key)
	entries, _ := raw.([]interface{})
	if len(entries) == 0 {
		return true
	}
	if len(entries) > 1 {
		*notes = append(*notes, legacyTag(ob)+": "+key+" lists more than one"+
			" server; the flat form has room for one, the first is used")
	}
	first, ok := entries[0].(map[string]interface{})
	if !ok {
		return true
	}
	for k, v := range first {
		if k == "users" && usersBelow {
			continue
		}
		legacyPut(settings, k, v)
	}
	if usersBelow {
		users, _ := first["users"].([]interface{})
		if len(users) > 1 {
			*notes = append(*notes, legacyTag(ob)+": more than one user; the"+
				" flat form has room for one, the first is used")
		}
		if len(users) > 0 {
			if user, ok := users[0].(map[string]interface{}); ok {
				for k, v := range user {
					legacyPut(settings, k, v)
				}
			}
		}
	}
	return true
}

// legacyPut sets a field unless the flat form already names it. A config
// that says something both ways means the flat one: that is the one the
// 26.11 parser read first too.
func legacyPut(settings map[string]interface{}, k string, v interface{}) {
	if _, has := settings[k]; !has {
		settings[k] = v
	}
}

// What the 26.11 core used when "concurrency" was left at zero, and how
// often it reused one connection. Written out because the 26.12 defaults are
// different numbers and a translated config should multiplex as it did.
const (
	legacyMuxConcurrency = 8
	legacyMuxReuse       = 128
)

// legacyMux turns the outbound's "mux" object into settings.multiplex.
// Reports whether it changed anything.
func legacyMux(ob map[string]interface{}, notes *[]string) bool {
	raw, present := ob["mux"]
	if !present {
		return false
	}
	delete(ob, "mux")
	mux, ok := raw.(map[string]interface{})
	if !ok {
		return true
	}
	if enabled, _ := mux["enabled"].(bool); !enabled {
		return true
	}
	proto := legacyProtocol(ob)
	if proto != "vless" && proto != "vmess" {
		*notes = append(*notes, legacyTag(ob)+": mux is on, and the 26.12 core"+
			" multiplexes VLESS and VMess only; this outbound runs without it")
		return true
	}
	settings, ok := ob["settings"].(map[string]interface{})
	if !ok {
		settings = map[string]interface{}{}
		ob["settings"] = settings
	}
	if _, has := settings["multiplex"]; has {
		return true
	}
	tcp := legacyInt(mux["concurrency"])
	udp := legacyInt(mux["xudpConcurrency"])
	// concurrency: negative meant "do not multiplex TCP", zero meant the
	// default.
	switch {
	case tcp < 0:
		tcp = 0
	case tcp == 0:
		tcp = legacyMuxConcurrency
	}
	// xudpConcurrency: zero meant "UDP rides the TCP connections", which is
	// also what a zero means now. Negative meant "leave UDP out of mux
	// altogether", and the 26.12 core has no way to say that while TCP is
	// multiplexed.
	if udp < 0 {
		if tcp > 0 {
			*notes = append(*notes, legacyTag(ob)+": xudpConcurrency was"+
				" negative (UDP kept out of mux); the 26.12 core cannot do"+
				" that beside a multiplexed TCP, so UDP rides the same"+
				" connections")
		}
		udp = 0
	}
	if tcp == 0 && udp == 0 {
		return true
	}
	multiplex := map[string]interface{}{}
	if tcp > 0 {
		multiplex["maxInnerConns"] = tcp
		multiplex["maxReuseTimes"] = legacyMuxReuse
	}
	if udp > 0 {
		multiplex["xudpMaxInnerConns"] = udp
		multiplex["xudpMaxReuseTimes"] = legacyMuxReuse
	}
	if s, _ := mux["xudpProxyUDP443"].(string); s != "" {
		multiplex["xudpProxyUDP443"] = s
	}
	settings["multiplex"] = multiplex
	return true
}

func legacyInt(v interface{}) int {
	switch n := v.(type) {
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return int(i)
		}
		if f, err := n.Float64(); err == nil {
			return int(f)
		}
	case float64:
		return int(n)
	case string:
		// "concurrency": "8" is accepted by the old parser's int16 too only
		// as a number, so a string here is simply not a number.
	}
	return 0
}
