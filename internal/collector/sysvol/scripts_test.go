// internal/collector/sysvol/scripts_test.go
//
// Recherche d'identifiants dans les scripts : formes reconnues, compte
// associé, masquage du secret, faux positifs écartés, NETLOGON.
package sysvol

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"
)

func TestScanLine(t *testing.T) {
	hits := []struct {
		line, kind, user, secret string
	}{
		{`net use Z: \\srv01\partage S3cr3t! /user:CORP\svc-map /persistent:no`, "net-use", `CORP\svc-map`, "S3cr3t!"},
		{`@NET USE * "\\srv01\data" "Pass word" /USER:svc`, "net-use", "svc", "Pass word"},
		{`C:\Windows\System32\net.exe use \\srv\ipc$ Hunter22 /u:adm`, "net-use", "adm", "Hunter22"},
		{`net user Administrateur Azerty123!`, "net-user", "Administrateur", "Azerty123!"},
		{`psexec.exe \\pc01 -u CORP\adm -p "P@ss w0rd" cmd /c whoami`, "psexec", `CORP\adm`, "P@ss w0rd"},
		{`cmdkey /add:srv01 /user:CORP\svc /pass:Winter2024`, "cmdkey", `CORP\svc`, "Winter2024"},
		{`schtasks /create /tn Sauvegarde /tr c:\b.cmd /ru CORP\svc-bk /rp Bk!2024 /sc daily`, "schtasks", `CORP\svc-bk`, "Bk!2024"},
		{`objNetwork.MapNetworkDrive "H:", "\\srv\home", False, "CORP\user1", "Soleil2023"`, "mapnetworkdrive", `CORP\user1`, "Soleil2023"},
		{`$pw = ConvertTo-SecureString "Pl@inText1" -AsPlainText -Force`, "securestring", "", "Pl@inText1"},
		{`$pw = ConvertTo-SecureString -String 'Pl@in2' -AsPlainText -Force`, "securestring", "", "Pl@in2"},
		{`Invoke-Thing -UserName svc-app -Password "AppP@ss"`, "password-param", "svc-app", "AppP@ss"},
		{`set ADMIN_PWD=Motdepasse1`, "set-variable", "", "Motdepasse1"},
		{`set "MDP=Bonjour!"`, "set-variable", "", "Bonjour!"},
		{`$cs = "Server=sql01;Database=app;User ID=sa;Password=SqlSa2020;"`, "connection-string", "sa", "SqlSa2020"},
		{`$AdminPassword = "Adm1n!"`, "assignment", "", "Adm1n!"},
		{`strPwd = "vbsecret"`, "assignment", "", "vbsecret"},
		{`var dbPassword='jsPass9';`, "assignment", "", "jsPass9"},
		{`0Parameters=/user:svc /password=IniPass1`, "connection-string", "svc", "IniPass1"},
	}
	for _, h := range hits {
		s, ok := scanLine(h.line)
		if !ok {
			t.Errorf("non relevé : %s", h.line)
			continue
		}
		if s.Kind != h.kind || s.UserName != h.user {
			t.Errorf("%s : %s/%q, attendu %s/%q", h.line, s.Kind, s.UserName, h.kind, h.user)
		}
		if strings.Contains(s.Excerpt, h.secret) || !strings.Contains(s.Excerpt, masked) {
			t.Errorf("secret non masqué : %q", s.Excerpt)
		}
	}
	misses := []string{
		`net use Z: \\srv01\partage /user:CORP\svc /persistent:no`,
		`net use Z: \\srv01\partage * /user:CORP\svc`,
		`net use Z: /delete`,
		`net user bob /domain`,
		`net user %USERNAME% %NEWPWD%`,
		`$pw = Read-Host -AsSecureString`,
		`$pw = ConvertTo-SecureString $plain -AsPlainText -Force`,
		`$cred = Get-Credential -Password $pw`,
		`$PasswordLength = 14`,
		`$password = $env:SVC_PWD`,
		`set PASSWORD=%1`,
		`set PASSWORD=`,
		`psexec \\pc01 -u adm -p * cmd`,
		`$bypass = "oui"`,
		`Write-Host "Saisir le mot de passe <password>"`,
		`$Password = "********"`,
		`schtasks /create /tn x /ru SYSTEM /tr c:\x.cmd`,
		`REM aucune information sensible`,
	}
	for _, m := range misses {
		if s, ok := scanLine(m); ok {
			t.Errorf("faux positif %s : %+v", m, s)
		}
	}
}

func TestScanScriptExcerpt(t *testing.T) {
	long := `$AdminPassword = "Adm1n!" # ` + strings.Repeat("x", 300)
	got := scanScript("echo début\r\n"+long+"\r\nnet user a Bb12345\r\n", "logon.ps1")
	if len(got) != 2 || got[0].Line != 2 || got[1].Line != 3 || got[0].File != "logon.ps1" {
		t.Fatalf("relevés : %+v", got)
	}
	if n := len([]rune(got[0].Excerpt)); n != maxExcerpt+1 {
		t.Errorf("extrait de %d caractères", n)
	}
	if !isScript("Scripts/Logon/a.PS1") || !isScript("x/scripts.ini") || isScript("a/b.exe") {
		t.Error("isScript")
	}
}

func TestCollectNetlogonAndScripts(t *testing.T) {
	r := &fakeReader{trees: map[string]fstest.MapFS{
		`\\dc01.corp.local\NETLOGON`: {
			"logon.bat":     {Data: []byte("@echo off\r\nnet use H: \\\\srv\\home Secret1 /user:CORP\\svc\r\n")},
			"tools/map.vbs": {Data: utf16LE(`o.MapNetworkDrive "Z:", "\\s\p", False, "u", "VbsPass1"`)},
			"readme.txt":    {Data: []byte("net user a Bb12345")}, // extension non analysée
			"sub/ok.ps1":    {Data: []byte("Write-Host ok")},
		},
		`\\dc01.corp.local\SysVol\corp.local\Policies\{G1}`: {
			"User/Scripts/Logon/map.cmd":    {Data: []byte("net use * \\\\srv\\x Pw123456 /user:a")},
			"Machine/Scripts/scripts.ini":   {Data: utf16LE("[Startup]\r\n0CmdLine=x.bat\r\n0Parameters=-Password Ini12345\r\n")},
			"Machine/Scripts/Startup/a.exe": {Data: []byte("net user a Bb12345")},
		},
	}}
	nl, err := CollectNetlogon(context.Background(), r, "dc01.corp.local", "corp.local")
	if err != nil || nl.Error != "" || nl.Scripts != 3 || len(nl.Secrets) != 2 {
		t.Fatalf("NETLOGON : %+v, %v", nl, err)
	}
	if nl.Secrets[0].File != "logon.bat" || nl.Secrets[0].Line != 2 || nl.Secrets[1].Kind != "mapnetworkdrive" {
		t.Errorf("relevés NETLOGON : %+v", nl.Secrets)
	}
	nl, _ = CollectNetlogon(context.Background(), r, "", "absent.local")
	if nl.Path != `\\absent.local\NETLOGON` || nl.Error == "" {
		t.Errorf("partage absent : %+v", nl)
	}

	c, err := readContent(context.Background(), r.trees[`\\dc01.corp.local\SysVol\corp.local\Policies\{G1}`])
	if err != nil || c.Scripts != 2 || len(c.Secrets) != 2 {
		t.Fatalf("scripts de GPO : %+v, %v", c, err)
	}
	if c.Secrets[0].File != "Machine/Scripts/scripts.ini" || c.Secrets[0].Kind != "password-param" || c.Secrets[1].Kind != "net-use" {
		t.Errorf("relevés GPO : %+v", c.Secrets)
	}
}
