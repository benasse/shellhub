package server

import (
	gliderssh "github.com/gliderlabs/ssh"
	gossh "golang.org/x/crypto/ssh"
)

// The pinned fork accepts auth-agent-req unconditionally. Filter that request
// before its default session handler, without modifying or replacing the fork.
type restrictedChannel struct {
	gossh.NewChannel
	ctx gliderssh.Context
}

func (c restrictedChannel) Accept() (gossh.Channel, <-chan *gossh.Request, error) {
	channel, incoming, err := c.NewChannel.Accept()
	if err != nil {
		return nil, nil, err
	}
	filtered := make(chan *gossh.Request)
	go func() {
		defer close(filtered)
		for request := range incoming {
			if request.Type == "auth-agent-req@openssh.com" || request.Type == "x11-req" {
				_ = request.Reply(false, nil)
				continue
			}
			select {
			case filtered <- request:
			case <-c.ctx.Done():
				return
			}
		}
	}()
	return channel, filtered, nil
}

func restrictedSessionHandler(server *gliderssh.Server, conn *gossh.ServerConn, channel gossh.NewChannel, ctx gliderssh.Context) {
	gliderssh.DefaultSessionHandler(server, conn, restrictedChannel{NewChannel: channel, ctx: ctx}, ctx)
}
