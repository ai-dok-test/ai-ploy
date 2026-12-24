package deploy

import (
	"log"
	"runtime/debug"
)

// The panic barrier of the background loops of the daemon.
//
// A panic inside a background loop must never reach the process: it would
// kill the whole control plane (the API, the reconciler, the monitor, the
// quota check and the egress reconciliation with it). Every long-running
// loop of the daemon runs its pass through guardLoop: the panic is logged
// with its stack and the loop continues with the next iteration.
//
// The barrier is per pass and not per loop: a failed pass must not skip the
// work of the other environments either. The reconciler and the monitor
// therefore guard every environment on its own, a panic of one environment
// does not stop the pass of the others.
//
// The deployment goroutine has its own barrier (the recover at the top of
// RunDeployment): a panic inside a deployment becomes a failed deployment.
func guardLoop(name string, fn func()) {
	defer func() {
		r := recover()
		if r == nil {
			return
		}
		log.Printf("%s: panic in the background loop: %v\n%s", name, r, debug.Stack())
	}()
	fn()
}
