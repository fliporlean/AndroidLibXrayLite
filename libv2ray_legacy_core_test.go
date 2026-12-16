package libv2ray

import (
	"strings"
	"testing"

	coreserial "github.com/xtls/xray-core/infra/conf/serial"
)

// The translated form, handed to the real parser of the core this is built
// against. The unit tests beside this file check what upgradeLegacyConfig
// writes; this one checks that the core takes it.
func TestLegacyAcceptedByCore(t *testing.T) {
	stream := `"streamSettings":{"network":"ws","security":"tls","wsSettings":{"path":"/a","headers":{"Host":"h.example.com"}},"tlsSettings":{"serverName":"h.example.com","fingerprint":"chrome"}}`
	mux := `"mux":{"enabled":true,"concurrency":8,"xudpConcurrency":16,"xudpProxyUDP443":"reject"}`
	cases := []struct{ name, outbound string }{
		{"vless", `{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"example.com","port":443,"users":[{"id":"11111111-2222-3333-4444-555555555555","encryption":"none","level":8}]}]},` + stream + `,` + mux + `}`},
		{"vmess", `{"tag":"proxy","protocol":"vmess","settings":{"vnext":[{"address":"example.com","port":443,"users":[{"id":"11111111-2222-3333-4444-555555555555","security":"auto","level":8}]}]},` + stream + `,` + mux + `}`},
		{"trojan", `{"tag":"proxy","protocol":"trojan","settings":{"servers":[{"address":"example.com","port":443,"password":"p","level":8}]},` + stream + `}`},
		{"shadowsocks", `{"tag":"proxy","protocol":"shadowsocks","settings":{"servers":[{"address":"example.com","port":8388,"method":"aes-256-gcm","password":"p"}]}}`},
		{"socks", `{"tag":"proxy","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":10819}]}}`},
		{"socks with user", `{"tag":"proxy","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":10819,"users":[{"user":"a","pass":"b"}]}]}}`},
		{"http", `{"tag":"proxy","protocol":"http","settings":{"servers":[{"address":"example.com","port":3128,"users":[{"user":"a","pass":"b"}]}]}}`},
	}
	for _, c := range cases {
		legacy := `{"log":{"loglevel":"warning"},"inbounds":[{"tag":"in","port":10808,"listen":"127.0.0.1","protocol":"socks","settings":{"udp":true}}],"outbounds":[` + c.outbound + `,{"tag":"direct","protocol":"freedom","settings":{}}]}`
		if _, err := coreserial.LoadJSONConfig(strings.NewReader(legacy)); err == nil {
			t.Logf("%s: the core takes the legacy form as it is", c.name)
		} else {
			t.Logf("%s: legacy form refused, as expected: %v", c.name, err)
		}
		upgraded, notes := upgradeLegacyConfigNotes(legacy)
		if _, err := coreserial.LoadJSONConfig(strings.NewReader(upgraded)); err != nil {
			t.Errorf("%s: the core refuses the translated form: %v\n%s", c.name, err, upgraded)
		}
		for _, n := range notes {
			t.Logf("%s: note: %s", c.name, n)
		}
	}
}
