package libv2ray

import (
	"encoding/json"
	"strings"
	"testing"

	coreserial "github.com/xtls/xray-core/infra/conf/serial"
)

// A decrypted share link, through the same steps StartLoopSecure runs, and
// then to the parser of the core this is built against.
func TestNwayLinkBuildsARunnableConfig(t *testing.T) {
	links := map[string]string{
		"vless ws tls":  "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&security=tls&sni=h.example.com&fp=chrome&type=ws&host=h.example.com&path=%2Fa#one",
		"vless reality": "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.example.com&fp=chrome&pbk=7xhH4b_VkliBxGulljcyPOH-bYUA2dl-XAdZAsfhk04&sid=6ba85179e30d4fc2&type=tcp#two",
		"trojan":        "trojan://secret@example.com:443?security=tls&sni=example.com&type=tcp#three",
	}
	for name, link := range links {
		full, err := nwayBuildAuto(link, true)
		if err != nil {
			t.Errorf("%s: build failed: %v", name, err)
			continue
		}
		var cfg map[string]interface{}
		if err := json.Unmarshal([]byte(full), &cfg); err != nil {
			t.Errorf("%s: not json: %v", name, err)
			continue
		}
		outs, _ := cfg["outbounds"].([]interface{})
		first, _ := outs[0].(map[string]interface{})
		if len(outs) != 3 || first["tag"] != "proxy" {
			t.Errorf("%s: outbounds are not proxy, direct, block: %s", name, full)
		}
		if ins, _ := cfg["inbounds"].([]interface{}); len(ins) != 1 {
			t.Errorf("%s: the SOCKS inbound was not added: %s", name, full)
		}
		if _, has := cfg["routing"]; has {
			t.Errorf("%s: a link config carries no routing", name)
		}
		if _, err := coreserial.LoadJSONConfig(strings.NewReader(upgradeLegacyConfig(full))); err != nil {
			t.Errorf("%s: the core refuses the built config: %v\n%s", name, err, full)
		}
	}
	// JSON is untouched by any of this, and rubbish is still refused.
	if _, err := nwayBuildAuto("not a config", false); err == nil {
		t.Error("rubbish was accepted")
	}
	if _, err := nwayBuildAuto(`{"outbounds":[{"protocol":"freedom","settings":{}}]}`, false); err != nil {
		t.Errorf("a JSON config stopped working: %v", err)
	}
}
