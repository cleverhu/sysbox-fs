package seccomp

import (
	"os"
	"testing"
)

func TestMemParserBytesArgsSizeGuard(t *testing.T) {
	sizes := []int{-1, maxSyscallBytesArgSize + 1, 135386709365136 /* production crash value */}
	for _, mp := range []memParser{&memParserIOvec{}, &memParserProcfs{}} {
		for _, size := range sizes {
			if _, err := mp.ReadSyscallBytesArgs(uint32(os.Getpid()), []memParserDataElem{{0x1000, size, nil}}); err == nil {
				t.Fatalf("%T size %d: expected error, got none", mp, size)
			}
		}
	}
}

// A panic while handling one seccomp notification must not take down the
// whole sysbox-fs process. A tracer without its service dependencies panics
// (nil pointer) as soon as processSyscall() looks up the container; process()
// must recover from it and answer that one syscall with an error.
func TestProcessRecoversFromPanic(t *testing.T) {
	tracer := &syscallTracer{seccompNotifPidTrk: newSeccompNotifPidTracker()}
	req := &sysRequest{ID: 1, Pid: 1}

	done := make(chan struct{})
	go func() {
		defer close(done)
		tracer.process(req, -1, "0123456789ab")
	}()
	<-done
}
