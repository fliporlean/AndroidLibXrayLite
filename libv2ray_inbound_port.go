package libv2ray

// libv2ray_inbound_port.go - the loopback port tun2socks dials, chosen by the app.
//
// The module's SOCKS inbound has always been on a fixed port (nwaySocksPort,
// 10808). Another VPN app that has not yet let go of that port makes the core
// fail to bind and the connection fail with it. The backend can now name the
// port; the Java side reads it (it is not a secret and travels beside the
// encrypted config, not inside it) and hands it over here before a start.
//
// Only the secure Xray path (StartLoopSecure -> nwayBuildAuto -> nwayAdopt)
// needs this: there the config is decrypted and completed in Go, so Go is the
// one that adds the inbound. On the ALFA path the Java scaffold already
// carries its inbounds, port included, and nothing here is consulted.
//
// Nothing changes for an app that never calls SetInboundPort: the port stays
// nwaySocksPort.

import "sync/atomic"

// 0 means "not set": use nwaySocksPort.
var nwayInboundPort atomic.Int32

// SetInboundPort names the loopback port of the module's SOCKS inbound for the
// starts that follow. A value outside 1024-65535 (0 included) puts the default
// back. Call it before StartLoopSecure; it does not touch a running core.
func SetInboundPort(port int32) {
	if port < 1024 || port > 65535 {
		port = 0
	}
	nwayInboundPort.Store(port)
}

// nwaySocksPortNow is the port nwayAdopt and nwaySocksInbound use.
func nwaySocksPortNow() int {
	if p := nwayInboundPort.Load(); p != 0 {
		return int(p)
	}
	return nwaySocksPort
}
