//go:build !windows

package agentd

func platformEnvFilePath() string { return "/etc/shellhub-agent.env" }
