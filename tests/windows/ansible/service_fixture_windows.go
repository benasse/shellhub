package main

import (
	"flag"
	"golang.org/x/sys/windows/svc"
	"os"
)

type fixture struct{}

func (*fixture) Execute(_ []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	s <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for c := range r {
		switch c.Cmd {
		case svc.Stop, svc.Shutdown:
			s <- svc.Status{State: svc.StopPending}
			return false, 0
		case svc.Interrogate:
			s <- c.CurrentStatus
		}
	}
	return false, 0
}
func main() {
	name := flag.String("name", "", "")
	flag.Parse()
	if *name == "" {
		os.Exit(2)
	}
	if svc.Run(*name, &fixture{}) != nil {
		os.Exit(1)
	}
}
