package windowshost

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// Minimal version of the stock bootstrap framing: first JSON object, four NULs,
// then the remaining input records passed to the actual script.
const ansibleFraming = "$codeJson = foreach ($in in $input) { if ([string]::Equals($in, \"`0`0`0`0\")) { break }; $in }; $code = ConvertFrom-Json -InputObject $codeJson; $input | & ([ScriptBlock]::Create($code.script));"

func ansibleCommand(script string) string {
	return "PowerShell -NoProfile -NonInteractive -ExecutionPolicy Unrestricted -EncodedCommand " + encode(script)
}
func ansibleInput(script, tail string) string {
	head, _ := json.Marshal(map[string]string{"script": script})
	return string(head) + "\n\x00\x00\x00\x00\n" + tail
}
func TestWindowsSessionAnsibleEncodedBootstrap(t *testing.T) {
	client, _ := fixture(t)
	session := newSession(t, client)
	script := `$lines=@($input); $null=ConvertFrom-Json '{"probe":true}'; [Console]::Out.Write(($lines -join "")); [Console]::Error.Write('intentional error'); exit 17`
	session.Stdin = strings.NewReader(ansibleInput(script, "entrée UTF8 漢字\n"))
	var stdout, stderr bytes.Buffer
	session.Stdout, session.Stderr = &stdout, &stderr
	err := session.Run(ansibleCommand(ansibleFraming))
	if exitCode(err) != 17 || stdout.String() != "entrée UTF8 漢字" || !strings.Contains(stderr.String(), "intentional error") {
		t.Fatalf("bootstrap code=%d stdout=%q stderr=%q", exitCode(err), stdout.String(), stderr.String())
	}
}
func TestWindowsSessionAnsibleMultipartInput(t *testing.T) {
	client, _ := fixture(t)
	session := newSession(t, client)
	script := `$lines=@($input); [Console]::Out.Write(($lines -join "|")); exit 19`
	session.Stdin = strings.NewReader(ansibleInput(script, "{\"tail\":\"été 漢字\"}\n\x00\x00\x00\x00\n"))
	output, err := session.Output(ansibleCommand(ansibleFraming))
	if exitCode(err) != 19 || string(output) != "{\"tail\":\"été 漢字\"}|\x00\x00\x00\x00" {
		t.Fatalf("multipart code=%d output=%q", exitCode(err), output)
	}
}
