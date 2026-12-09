package main

import "testing"

const devID = `Executable=/Applications/Google Chrome.app/Contents/MacOS/Google Chrome
Identifier=com.google.Chrome
CodeDirectory v=20500 size=1234 flags=0x10000(runtime) hashes=10+7 location=embedded
Authority=Developer ID Application: Google LLC (EQHXZ8M8AV)
Authority=Developer ID Certification Authority
Authority=Apple Root CA
TeamIdentifier=EQHXZ8M8AV
`

const appleSys = `Identifier=com.apple.finder
CodeDirectory v=20400 flags=0x2000(library-validation) hashes=794+7
Platform identifier=27
Authority=Software Signing
Authority=Apple Code Signing Certification Authority
Authority=Apple Root CA
TeamIdentifier=not set
`

const adhoc = `Identifier=a.out
CodeDirectory v=20400 size=26334 flags=0x20002(adhoc,linker-signed) hashes=820+0
Signature=adhoc
Info.plist=not bound
TeamIdentifier=not set
`

func TestParseCodesign(t *testing.T) {
	cases := []struct {
		name, in, kind string
	}{
		{"devid", devID, "developer-id"},
		{"apple", appleSys, "apple"},
		{"adhoc", adhoc, "adhoc"},
		{"missing", "/x/y: No such file or directory\n", "missing"},
		{"unsigned", "/x/y: code object is not signed at all\n", "unsigned"},
		{"invalid", "/x/y: invalid signature (code or signature have been modified)\n", "invalid"},
		{"appstore", "Authority=Apple Mac OS Application Signing\nAuthority=Apple Worldwide Developer Relations Certification Authority\n", "app-store"},
		{"dev", "Authority=Apple Development: me@example.com (ABCDE12345)\n", "development"},
	}
	for _, c := range cases {
		if got := parseCodesign(c.in); got.Kind != c.kind {
			t.Errorf("%s: want %s got %s", c.name, c.kind, got.Kind)
		}
	}
	r := parseCodesign(devID)
	if r.Signer != "Google LLC (EQHXZ8M8AV)" || r.Team != "EQHXZ8M8AV" || !r.Hardened {
		t.Errorf("devid details wrong: %+v", r)
	}
	if parseCodesign(appleSys).Team != "" {
		t.Error("team 'not set' should be empty")
	}
}

func TestParseSpctlAndBundle(t *testing.T) {
	if parseSpctl("/A.app: accepted\nsource=Notarized Developer ID\n") != "yes" {
		t.Error("notarized")
	}
	if parseSpctl("/A.app: accepted\nsource=Developer ID\n") != "no" {
		t.Error("developer id only")
	}
	if appBundle("/Applications/A.app/Contents/MacOS/A") != "/Applications/A.app" || appBundle("/usr/bin/x") != "/usr/bin/x" {
		t.Error("appBundle")
	}
}

func TestParsePS(t *testing.T) {
	ps := parsePS("  1 /sbin/launchd\n 22 /Applications/My App.app/Contents/MacOS/My App\n 33 kernel_task\n")
	if len(ps) != 2 || ps[1].Path != "/Applications/My App.app/Contents/MacOS/My App" || ps[1].Name != "My App" {
		t.Fatalf("%+v", ps)
	}
}

func TestParseAuthenticode(t *testing.T) {
	out := "\"Id\",\"Name\",\"Path\",\"Status\",\"Subject\"\r\n" +
		"\"4\",\"svchost\",\"C:\\Windows\\svchost.exe\",\"Valid\",\"CN=Microsoft Windows, O=Microsoft Corporation\"\r\n" +
		"\"9\",\"chrome\",\"C:\\chrome.exe\",\"Valid\",\"CN=\"\"Google LLC\"\", O=Google LLC\"\r\n" +
		"\"10\",\"tool\",\"C:\\tool.exe\",\"NotSigned\",\"\"\r\n"
	ps := parseAuthenticode(out)
	if len(ps) != 3 {
		t.Fatalf("%+v", ps)
	}
	if ps[0].Kind != "apple" || ps[1].Kind != "developer-id" || ps[1].Signer != "Google LLC" || ps[2].Kind != "unsigned" {
		t.Errorf("%+v", ps)
	}
}

func TestCheckAllDedupes(t *testing.T) {
	calls := 0
	var j = 1
	jobs = &j
	in := []info{{PID: 1, Path: "/a"}, {PID: 2, Path: "/a"}, {PID: 3, Path: "/b"}}
	res := checkAll(in, func(p info) info { calls++; return info{Kind: "adhoc"} })
	if calls != 2 || len(res) != 3 || res[1].PID != 2 || res[1].Kind != "adhoc" {
		t.Fatalf("calls=%d res=%+v", calls, res)
	}
}
