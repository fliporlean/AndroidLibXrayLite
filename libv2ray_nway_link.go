package libv2ray

import (
	"encoding/json"
	"errors"
	"fmt"
)

// The encrypted config as a share link, with no ALFA tunnel in front of it.
//
// StartLoopSecure took a whole Xray config and nothing else: a decrypted
// "vless://..." was refused as "phase 2". A link was only ever read where it
// named the upstream of the ALFA tunnel. This is phase 2 - the plain Xray
// connection, from a link, the same way it works from JSON.
//
// The link becomes one outbound through alfaToOutbound, the converter the
// upstream path already uses, so a link means the same server whichever
// field it arrives in. Around it goes the smallest config that runs:
//
//   outbounds   the link, tagged "proxy", first - and with no routing rules
//               the first outbound carries everything
//               "direct" and "block", so a config that is later given rules
//               has the tags they would name
//
// No "routing", no "dns": all traffic goes through the tunnel and names are
// resolved at the far end. The SOCKS inbound, the traffic-stats policy and
// the uplink rewrite are added by the same functions that add them to a JSON
// config, after this returns - nothing past this point knows the config
// started as a link.
//
// The plaintext link is read and turned into JSON here, in native code, and
// is never returned to the caller.

const nwayLinkProxyTag = "proxy"

// nwayFromLink returns the full config, as JSON, for a decrypted share link.
func nwayFromLink(link string) (string, error) {
	if !alfaLooksLikeLink(link) {
		return "", errors.New("neither a { … } config nor a share link this" +
			" module reads (vless://, trojan://, vmess://, ss://, socks5://)")
	}
	proxy, err := alfaToOutbound(link)
	if err != nil {
		return "", fmt.Errorf("link: %w", err)
	}
	proxy["tag"] = nwayLinkProxyTag
	cfg := map[string]interface{}{
		"log": map[string]interface{}{"loglevel": "warning"},
		"outbounds": []interface{}{
			proxy,
			map[string]interface{}{
				"tag":      "direct",
				"protocol": "freedom",
				"settings": map[string]interface{}{},
			},
			map[string]interface{}{
				"tag":      "block",
				"protocol": "blackhole",
				"settings": map[string]interface{}{},
			},
		},
	}
	out, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	return string(out), nil
}
