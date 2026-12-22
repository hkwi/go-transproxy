package transproxy

import (
	"log"
	"net"
	"os"
	"syscall"
)

func fileLimitErrno(err error) string {
	for depth := 0; err != nil && depth < 8; depth++ {
		switch e := err.(type) {
		case syscall.Errno:
			switch e {
			case syscall.EMFILE:
				return "EMFILE"
			case syscall.ENFILE:
				return "ENFILE"
			}
			return ""
		case *net.OpError:
			err = e.Err
		case *os.SyscallError:
			err = e.Err
		case *os.PathError:
			err = e.Err
		case interface{ Unwrap() error }:
			err = e.Unwrap()
		default:
			return ""
		}
	}
	return ""
}

func logUpstreamDialFailure(level, category string, err error) {
	if errno := fileLimitErrno(err); errno != "" {
		log.Printf("%s: Failed to connect to destination - %v category='%s' event=fd_exhausted phase=upstream_dial errno=%s",
			level, err, category, errno)
		return
	}
	log.Printf("%s: Failed to connect to destination - %v category='%s'", level, err, category)
}
