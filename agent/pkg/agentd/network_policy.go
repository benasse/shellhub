package agentd

// A mode must explicitly disable the legacy network proxy; existing Unix modes
// retain their behavior. Windows v1 never exposes this tunnel route.
func networkProxyDisabled(mode Mode) bool {
	policy, ok := mode.(interface{ DisableNetworkProxy() bool })
	return ok && policy.DisableNetworkProxy()
}
