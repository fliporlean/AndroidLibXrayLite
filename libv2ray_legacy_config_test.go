package libv2ray

import (
	"encoding/json"
	"reflect"
	"testing"
)

func legacyParse(t *testing.T, s string) map[string]interface{} {
	t.Helper()
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("not json: %v\n%s", err, s)
	}
	return m
}

func legacyOutbound(t *testing.T, s string, i int) map[string]interface{} {
	t.Helper()
	return legacyParse(t, s)["outbounds"].([]interface{})[i].(map[string]interface{})
}

func TestLegacyVlessVnextAndMux(t *testing.T) {
	in := `{"log":{"loglevel":"warning"},"inbounds":[{"port":10808,"protocol":"socks"}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"example.com","port":443,"users":[{"id":"11111111-2222-3333-4444-555555555555","encryption":"none","flow":"","level":8}]}]},"streamSettings":{"network":"ws","security":"tls","wsSettings":{"path":"/a?ed=2560","headers":{"Host":"h.example.com"}},"tlsSettings":{"serverName":"h.example.com","fingerprint":"chrome","alpn":["http/1.1"]},"sockopt":{"dialerProxy":"frag"}},"mux":{"enabled":true,"concurrency":8,"xudpConcurrency":16,"xudpProxyUDP443":"reject"}},{"tag":"frag","protocol":"freedom","settings":{"fragment":{"packets":"tlshello","length":"10-20","interval":"10-20"}}},{"tag":"block","protocol":"blackhole"}]}`
	out, notes := upgradeLegacyConfigNotes(in)
	if len(notes) != 0 {
		t.Fatalf("unexpected notes: %v", notes)
	}
	ob := legacyOutbound(t, out, 0)
	want := map[string]interface{}{
		"address": "example.com", "port": float64(443),
		"id": "11111111-2222-3333-4444-555555555555", "encryption": "none", "flow": "", "level": float64(8),
		"multiplex": map[string]interface{}{"maxInnerConns": float64(8), "maxReuseTimes": float64(128), "xudpMaxInnerConns": float64(16), "xudpMaxReuseTimes": float64(128), "xudpProxyUDP443": "reject"},
	}
	if !reflect.DeepEqual(ob["settings"], want) {
		t.Fatalf("settings:\n got %v\nwant %v", ob["settings"], want)
	}
	if _, has := ob["mux"]; has {
		t.Fatal("mux left behind")
	}
	// Everything that is not the two legacy shapes is exactly as it was.
	before, after := legacyParse(t, in), legacyParse(t, out)
	if !reflect.DeepEqual(before["log"], after["log"]) || !reflect.DeepEqual(before["inbounds"], after["inbounds"]) {
		t.Fatal("log/inbounds changed")
	}
	if !reflect.DeepEqual(legacyOutbound(t, in, 0)["streamSettings"], ob["streamSettings"]) {
		t.Fatal("streamSettings changed")
	}
	if !reflect.DeepEqual(legacyOutbound(t, in, 1), legacyOutbound(t, out, 1)) || !reflect.DeepEqual(legacyOutbound(t, in, 2), legacyOutbound(t, out, 2)) {
		t.Fatal("freedom/blackhole outbounds changed")
	}
}

func TestLegacyOtherProtocols(t *testing.T) {
	cases := []struct {
		name, in string
		want     map[string]interface{}
	}{
		{"vmess", `{"outbounds":[{"protocol":"vmess","settings":{"vnext":[{"address":"1.2.3.4","port":8443,"users":[{"id":"u","alterId":0,"security":"auto","level":8}]}]}}]}`,
			map[string]interface{}{"address": "1.2.3.4", "port": float64(8443), "id": "u", "alterId": float64(0), "security": "auto", "level": float64(8)}},
		{"trojan", `{"outbounds":[{"protocol":"trojan","settings":{"servers":[{"address":"t.example","port":443,"password":"p","level":8}]}}]}`,
			map[string]interface{}{"address": "t.example", "port": float64(443), "password": "p", "level": float64(8)}},
		{"shadowsocks", `{"outbounds":[{"protocol":"shadowsocks","settings":{"servers":[{"address":"s.example","port":8388,"method":"chacha20-ietf-poly1305","password":"p"}]}}]}`,
			map[string]interface{}{"address": "s.example", "port": float64(8388), "method": "chacha20-ietf-poly1305", "password": "p"}},
		{"socks with user", `{"outbounds":[{"protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":10819,"users":[{"user":"a","pass":"b","level":0}]}]}}]}`,
			map[string]interface{}{"address": "127.0.0.1", "port": float64(10819), "user": "a", "pass": "b", "level": float64(0)}},
		{"socks bare", `{"outbounds":[{"protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":10819}]}}]}`,
			map[string]interface{}{"address": "127.0.0.1", "port": float64(10819)}},
		{"http", `{"outbounds":[{"protocol":"http","settings":{"servers":[{"address":"p.example","port":3128,"users":[{"user":"a","pass":"b"}]}]}}]}`,
			map[string]interface{}{"address": "p.example", "port": float64(3128), "user": "a", "pass": "b"}},
	}
	for _, c := range cases {
		out := upgradeLegacyConfig(c.in)
		if got := legacyOutbound(t, out, 0)["settings"]; !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s:\n got %v\nwant %v", c.name, got, c.want)
		}
	}
}

func TestLegacyMuxRules(t *testing.T) {
	mk := func(proto, mux string) string {
		return `{"outbounds":[{"protocol":"` + proto + `","settings":{"address":"a","port":1},"mux":` + mux + `}]}`
	}
	cases := []struct {
		name, in string
		want     interface{}
		notes    int
	}{
		{"default concurrency is 8", mk("vless", `{"enabled":true}`), map[string]interface{}{"maxInnerConns": float64(8), "maxReuseTimes": float64(128)}, 0},
		{"tcp off, udp on", mk("vless", `{"enabled":true,"concurrency":-1,"xudpConcurrency":16,"xudpProxyUDP443":"allow"}`), map[string]interface{}{"xudpMaxInnerConns": float64(16), "xudpMaxReuseTimes": float64(128), "xudpProxyUDP443": "allow"}, 0},
		{"both off", mk("vless", `{"enabled":true,"concurrency":-1,"xudpConcurrency":-1}`), nil, 0},
		{"udp excluded cannot be said", mk("vmess", `{"enabled":true,"concurrency":4,"xudpConcurrency":-1}`), map[string]interface{}{"maxInnerConns": float64(4), "maxReuseTimes": float64(128)}, 1},
		{"disabled", mk("vless", `{"enabled":false,"concurrency":8}`), nil, 0},
		{"trojan has none", mk("trojan", `{"enabled":true,"concurrency":8}`), nil, 1},
	}
	for _, c := range cases {
		out, notes := upgradeLegacyConfigNotes(c.in)
		ob := legacyOutbound(t, out, 0)
		got := ob["settings"].(map[string]interface{})["multiplex"]
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s:\n got %v\nwant %v", c.name, got, c.want)
		}
		if _, has := ob["mux"]; has {
			t.Errorf("%s: mux left behind", c.name)
		}
		if len(notes) != c.notes {
			t.Errorf("%s: notes %v", c.name, notes)
		}
	}
}

func TestLegacyLeavesTheRestAlone(t *testing.T) {
	same := []string{
		// already flat: the very same string comes back
		`{"outbounds":[{"protocol":"vless","settings":{"address":"a","port":443,"id":"u","encryption":"none","multiplex":{"maxInnerConns":8}}}]}`,
		// dns "servers" is not an outbound's
		`{"dns":{"servers":["1.1.1.1"]},"outbounds":[{"protocol":"freedom","settings":{}}]}`,
		// not json
		`// comment` + "\n" + `{"outbounds":[{"protocol":"vless","settings":{"vnext":[]}}]}`,
		``,
	}
	for _, s := range same {
		if out := upgradeLegacyConfig(s); out != s {
			t.Errorf("changed:\n in  %s\n out %s", s, out)
		}
	}
	// flat wins when a config says it both ways; a big number survives
	out := upgradeLegacyConfig(`{"big":12345678901234567890,"outbounds":[{"protocol":"vless","settings":{"address":"flat","port":1,"vnext":[{"address":"nested","port":2,"users":[{"id":"u"}]}]}}]}`)
	s := legacyOutbound(t, out, 0)["settings"].(map[string]interface{})
	if s["address"] != "flat" || s["id"] != "u" || s["vnext"] != nil {
		t.Errorf("both ways: %v", s)
	}
	if !json.Valid([]byte(out)) || !legacyContains(out, "12345678901234567890") {
		t.Errorf("number mangled: %s", out)
	}
	// two servers: first one, and it says so
	_, notes := upgradeLegacyConfigNotes(`{"outbounds":[{"tag":"x","protocol":"trojan","settings":{"servers":[{"address":"a","port":1,"password":"p"},{"address":"b","port":2,"password":"q"}]}}]}`)
	if len(notes) != 1 {
		t.Errorf("notes: %v", notes)
	}
}

func legacyContains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}
