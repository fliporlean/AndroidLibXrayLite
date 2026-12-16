package libv2ray

// -----------------------------------------------------------------------------
// libv2ray_alfa_plain.go
//
// PLAINTEXT twin of StartLoopSecureAlfa (libv2ray_alfa.go), for a build whose
// ALFA server config arrives already in the clear (no libEncryption, no blob).
//
// The ONLY difference from StartLoopSecureAlfa is that there is no nwayDecrypt
// step: the caller passes the ALFA config directly as plainConfig. Everything
// after (alfaSplice, the uplink rewrite, doStartLoop) is byte-for-byte the same
// path, so every ALFA mode behaves exactly as the secure path does.
//
// Additive only: no existing file is touched. alfaSplice / nwayWithUplink /
// doStartLoop / setEnvVariable / tunFdKey all live in the existing files and
// are reused unchanged.
// -----------------------------------------------------------------------------

import (
	"errors"
	"fmt"
	"log"
	"strconv"
)

// StartLoopAlfa is the plaintext twin of StartLoopSecureAlfa.
//
//	scaffold    the NON-SECRET ALFA Xray JSON (same as the secure path).
//	plainConfig the ALFA config JSON IN THE CLEAR (the secure path's decrypted
//	            blob; here it arrives already decrypted from the caller).
//	enableStats whether to inject the traffic-stats policy.
//	uplinkPort  the live uplink loopback port, or <=0 for none.
//	tunFd       0 here, same as StartLoop.
func (x *CoreController) StartLoopAlfa(scaffold string, plainConfig string, enableStats bool, uplinkPort int32, tunFd int32) error {
	if plainConfig == "" {
		return errors.New("alfa: empty config")
	}

	full, err := alfaSplice(scaffold, plainConfig, enableStats)
	if err != nil {
		return fmt.Errorf("alfa: splice failed: %w", err)
	}

	if uplinkPort > 0 {
		rewritten, applied := nwayWithUplink(full, int(uplinkPort))
		if !applied {
			return errors.New("alfa: uplink could not be applied")
		}
		full = rewritten
	}

	setEnvVariable(tunFdKey, strconv.Itoa(int(tunFd)))

	// x.coreMutex.Lock()
	// defer x.coreMutex.Unlock()
	//
	// if x.IsRunning {
	// The 26.12 wrapper keeps its lock and its running state to itself:
	// StartLoop takes the lock, repeats this check and starts the core.
	if x.GetIsRunning() {
		log.Println("Core is already running")
		return nil
	}
	// return x.doStartLoop(full)
	return x.StartLoop(full, tunFd)
}
