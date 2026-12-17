// This client accepts the temporary test password on stdin, never in argv or
// a file. It is run by the isolated Windows qualification, not by the agent.
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

func main() {
	address := flag.String("address", "", "SSH relay")
	login := flag.String("login", "", "ShellHub login")
	username := flag.String("username", "", "expected local username")
	sid := flag.String("sid", "", "expected process SID")
	fingerprint := flag.String("fingerprint", "", "trusted relay host key")
	keyPath := flag.String("key", "", "optional authorized SSH client key")
	publicKeyPath := flag.String("public-key", "", "publish an ephemeral client public key")
	continuePath := flag.String("continue-file", "", "qualification authorization signal")
	flag.Parse()
	var input struct{ Password string }
	data, err := io.ReadAll(io.LimitReader(os.Stdin, 64*1024))
	if err != nil {
		panic("cannot read test input")
	}
	err = json.Unmarshal(data, &input)
	clear(data)
	if err != nil || input.Password == "" {
		panic("invalid test input")
	}
	waitFor := func(path string) {
		deadline := time.Now().Add(150 * time.Second)
		for {
			if _, err := os.Stat(path); err == nil {
				return
			}
			if time.Now().After(deadline) {
				panic("qualification authorization timed out")
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	var ephemeral ssh.Signer
	if *publicKeyPath != "" {
		private, e := rsa.GenerateKey(rand.Reader, 2048)
		if e != nil {
			panic(e)
		}
		ephemeral, e = ssh.NewSignerFromKey(private)
		if e != nil {
			panic(e)
		}
		if e = os.WriteFile(*publicKeyPath, ssh.MarshalAuthorizedKey(ephemeral.PublicKey()), 0600); e != nil {
			panic(e)
		}
		if e = os.WriteFile(*publicKeyPath+".fingerprint", []byte(ssh.FingerprintLegacyMD5(ephemeral.PublicKey())), 0600); e != nil {
			panic(e)
		}
	}
	if *continuePath != "" {
		waitFor(*continuePath)
	}
	connect := func(auth ssh.AuthMethod) (*ssh.Client, error) {
		raw, e := net.DialTimeout("tcp", *address, 10*time.Second)
		if e != nil {
			return nil, e
		}
		_ = raw.SetDeadline(time.Now().Add(20 * time.Second))
		conn, chans, reqs, e := ssh.NewClientConn(raw, *address, &ssh.ClientConfig{User: *login, Auth: []ssh.AuthMethod{auth}, HostKeyAlgorithms: []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}, HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			if *fingerprint == "" || ssh.FingerprintSHA256(k) != *fingerprint {
				return fmt.Errorf("relay host key mismatch")
			}
			return nil
		}})
		if e != nil {
			raw.Close()
			return nil, e
		}
		_ = raw.SetDeadline(time.Time{})
		client := ssh.NewClient(conn, chans, reqs)
		time.AfterFunc(45*time.Second, func() { client.Close() })
		return client, nil
	}
	client, err := connect(ssh.Password(input.Password))
	if err != nil {
		fmt.Fprintln(os.Stderr, "password-only SSH authentication failed:", err)
		os.Exit(1)
	}
	defer client.Close()
	fmt.Println("PASS password-only authentication through ShellHub relay")
	session, err := client.NewSession()
	if err != nil {
		panic(err)
	}
	result, err := session.Output(`$i=[Security.Principal.WindowsIdentity]::GetCurrent(); [pscustomobject]@{name=$i.Name;sid=$i.User.Value;admin=([Security.Principal.WindowsPrincipal]$i).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator);profile=$env:USERPROFILE;version=$PSVersionTable.PSVersion.ToString()} | ConvertTo-Json -Compress`)
	session.Close()
	if err != nil {
		panic("PowerShell command failed")
	}
	var identity struct {
		Name, SID, Profile, Version string
		Admin                       bool
	}
	if json.Unmarshal(result, &identity) != nil || identity.SID != *sid || !identity.Admin || !strings.HasSuffix(strings.ToLower(identity.Name), `\`+strings.ToLower(*username)) || !strings.HasPrefix(identity.Version, "5.1.") {
		panic("session did not retain the dedicated service identity")
	}
	fmt.Println("PASS dedicated local account SID, effective administrator and PowerShell 5.1")
	sc, err := sftp.NewClient(client)
	if err != nil {
		panic(err)
	}
	file := fmt.Sprintf("shellhub-password-%d.bin", time.Now().UnixNano())
	payload := bytes.Repeat([]byte("password-auth\x00été\xff"), 256)
	func() {
		defer sc.Remove(file)
		out, e := sc.Create(file)
		if e != nil {
			panic(e)
		}
		_, e = out.Write(payload)
		out.Close()
		if e != nil {
			panic(e)
		}
		in, e := sc.Open(file)
		if e != nil {
			panic(e)
		}
		back, e := io.ReadAll(in)
		in.Close()
		if e != nil || sha256.Sum256(back) != sha256.Sum256(payload) {
			panic("SFTP password-auth roundtrip failed")
		}
	}()
	sc.Close()
	fmt.Println("PASS SFTP binary roundtrip under password-authenticated service identity")
	if *keyPath != "" {
		key, err := os.ReadFile(*keyPath)
		if err != nil {
			panic(err)
		}
		signer, err := ssh.ParsePrivateKey(key)
		clear(key)
		if err != nil {
			panic("invalid temporary client key")
		}
		keyClient, err := connect(ssh.PublicKeys(signer))
		if err != nil {
			panic("publickey authentication regression")
		}
		keyClient.Close()
		fmt.Println("PASS publickey authentication remains available on the same device")
	}
	if ephemeral != nil {
		keyClient, e := connect(ssh.PublicKeys(ephemeral))
		if e != nil {
			panic("ephemeral publickey authentication failed")
		}
		keyClient.Close()
		fmt.Println("PASS publickey authentication remains available on the same device")
		if *continuePath != "" {
			if e = os.WriteFile(*continuePath+".key-used", []byte("ready"), 0600); e != nil {
				panic(e)
			}
			waitFor(*continuePath + ".revoked")
			if denied, e := connect(ssh.PublicKeys(ephemeral)); e == nil {
				denied.Close()
				panic("revoked key accepted")
			}
			passwordClient, e := connect(ssh.Password(input.Password))
			if e != nil {
				panic("valid Windows password stopped working after key revocation")
			}
			passwordClient.Close()
			fmt.Println("PASS key revocation refuses the key but preserves Windows password authentication")
		}
	}
	// Run the deliberate failure last: a host may lock an account after one
	// bad attempt. Never weaken the host lockout policy for qualification.
	if denied, e := connect(ssh.Password(input.Password + "-incorrect")); e == nil {
		denied.Close()
		panic("wrong password accepted")
	}
	fmt.Println("PASS wrong Windows password refused")
	input.Password = ""
}
