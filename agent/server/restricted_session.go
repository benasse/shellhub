package server

import (
	"context"
	gliderssh "github.com/gliderlabs/ssh"
	"github.com/shellhub-io/shellhub/agent/server/modes"
	gossh "golang.org/x/crypto/ssh"
	"sync"
	"time"
)

// The fork shares the connection context across channels. Session-specific
// state and cancellation must remain local when several Windows shells coexist.
type channelContext struct {
	gliderssh.Context
	lifetime context.Context
	values   sync.Map
	mu       sync.Mutex
}

func (c *channelContext) Deadline() (time.Time, bool) { return c.lifetime.Deadline() }
func (c *channelContext) Done() <-chan struct{}       { return c.lifetime.Done() }
func (c *channelContext) Err() error                  { return c.lifetime.Err() }
func (c *channelContext) Value(key any) any {
	if value, ok := c.values.Load(key); ok {
		return value
	}
	return c.Context.Value(key)
}
func (c *channelContext) SetValue(key, value any)              { c.values.Store(key, value) }
func (c *channelContext) Lock()                                { c.mu.Lock() }
func (c *channelContext) Unlock()                              { c.mu.Unlock() }
func (c *channelContext) ConnectionContext() gliderssh.Context { return c.Context }

// The pinned fork accepts auth-agent-req unconditionally. Filter that request
// before its default session handler, without modifying or replacing the fork.
type restrictedChannel struct {
	gossh.NewChannel
	ctx gliderssh.Context
}

type terminalInputChannel struct {
	gossh.Channel
	ctx gliderssh.Context
}

func (c terminalInputChannel) Read(p []byte) (int, error) {
	n, err := c.Channel.Read(p)
	interrupt, ok := c.ctx.Value(modes.PtyInterruptKey{}).(func() error)
	if !ok {
		return n, err
	}
	kept := 0
	for _, value := range p[:n] {
		if value == 3 && interrupt() == nil {
			continue
		}
		p[kept] = value
		kept++
	}
	return kept, err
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
	return terminalInputChannel{Channel: channel, ctx: c.ctx}, filtered, nil
}

func restrictedSessionHandler(server *gliderssh.Server, conn *gossh.ServerConn, channel gossh.NewChannel, ctx gliderssh.Context) {
	lifetime, cancel := context.WithCancel(ctx)
	defer cancel()
	local := &channelContext{Context: ctx, lifetime: lifetime}
	gliderssh.DefaultSessionHandler(server, conn, restrictedChannel{NewChannel: channel, ctx: local}, local)
}
