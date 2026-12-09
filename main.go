package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const version = "1.0.0"

var toolName = "lssign"

// ═══ MODEL ═══

type info struct {
	PID      int
	Name     string
	Path     string
	Kind     string // apple | developer-id | app-store | development | adhoc | unsigned | invalid | other | unknown
	Signer   string
	Team     string
	Hardened bool
	Notar    string // "yes" | "no" | "" (not checked)
}

var (
	showAll = flag.Bool("a", false, "include Apple/Microsoft system software (hidden by default)")
	onlyBad = flag.Bool("u", false, "only unsigned, ad-hoc or invalid processes")
	notar   = flag.Bool("n", false, "macOS: also check notarization (slower)")
	nameF   = flag.String("c", "", "only processes whose name or path contains `TEXT`")
	pidF    = flag.Int("p", 0, "only this `PID`")
	jobs    = flag.Int("j", 8, "parallel `WORKERS`")
)

const help = `USAGE
    lssign [-a] [-u] [-n] [-c TEXT] [-p PID] [-j N]

Shows who signed each running program: Apple, an identified developer,
the App Store, nobody (unsigned), or just the developer's own machine
(ad-hoc) — plus hardened-runtime and notarization status. A program whose
file has been deleted or moved while it runs is flagged as "missing".

OPTIONS
    -a        Include Apple (macOS) / Microsoft (Windows) system software
    -u        Only unsigned, ad-hoc and invalid code: the stuff worth a look
    -n        macOS: also check notarization with spctl (slower)
    -c TEXT   Name or path contains TEXT
    -p PID    One process
    -j N      Parallel checks (default 8)
    -V / -h   Version / help

PLATFORMS
    macOS    codesign + spctl (built in)
    Windows  Get-AuthenticodeSignature via PowerShell
    Linux    Not supported: Linux has no code-signing standard for programs

EXIT STATUS
    0 normally; with -u, 1 if anything unsigned/ad-hoc/invalid is running

EXAMPLES
    lssign                 # third-party software and who signed it
    lssign -u              # anything unsigned or ad-hoc signed?
    lssign -n -c chrome    # signed AND notarized?
    lssign -a -p 1234`

// ═══ MACOS ═══

// combined runs a command and returns stdout+stderr (codesign reports on stderr).
func combined(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var b bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr = &b, &b
	err := cmd.Run()
	return b.String(), err
}

// parseCodesign classifies the output of `codesign -dvv <path>`.
func parseCodesign(out string) info {
	r := info{Kind: "other"}
	if strings.Contains(out, "No such file or directory") {
		r.Kind = "missing"
		return r
	}
	if strings.Contains(out, "not signed at all") {
		r.Kind = "unsigned"
		return r
	}
	if strings.Contains(out, "invalid signature") || strings.Contains(out, "code or signature have been modified") {
		r.Kind = "invalid"
		return r
	}
	var auths []string
	platform := false
	adhoc := false
	for _, ln := range strings.Split(out, "\n") {
		ln = strings.TrimSpace(ln)
		switch {
		case strings.HasPrefix(ln, "Authority="):
			auths = append(auths, strings.TrimPrefix(ln, "Authority="))
		case strings.HasPrefix(ln, "TeamIdentifier="):
			if v := strings.TrimPrefix(ln, "TeamIdentifier="); v != "not set" {
				r.Team = v
			}
		case strings.HasPrefix(ln, "Platform identifier="):
			platform = true
		case ln == "Signature=adhoc":
			adhoc = true
		case strings.HasPrefix(ln, "CodeDirectory "):
			if i := strings.Index(ln, "flags="); i >= 0 {
				fl := ln[i:]
				if j := strings.Index(fl, " "); j >= 0 {
					fl = fl[:j]
				}
				r.Hardened = strings.Contains(fl, "runtime")
				if strings.Contains(fl, "adhoc") {
					adhoc = true
				}
			}
		}
	}
	switch {
	case len(auths) > 0:
		leaf := auths[0]
		r.Signer = leaf
		switch {
		case strings.HasPrefix(leaf, "Developer ID Application"):
			r.Kind = "developer-id"
			r.Signer = strings.TrimPrefix(leaf, "Developer ID Application: ")
		case strings.HasPrefix(leaf, "Apple Mac OS Application Signing"), strings.HasPrefix(leaf, "3rd Party Mac Developer Application"):
			r.Kind = "app-store"
		case strings.HasPrefix(leaf, "Apple Development"), strings.HasPrefix(leaf, "Mac Developer"), strings.HasPrefix(leaf, "Apple Distribution"):
			r.Kind = "development"
		case leaf == "Software Signing" || leaf == "macOS Software Signing" || platform || strings.HasPrefix(leaf, "Apple Root"):
			r.Kind = "apple"
			r.Signer = "Apple"
		}
	case adhoc:
		r.Kind = "adhoc"
	case platform:
		r.Kind = "apple"
		r.Signer = "Apple"
	}
	return r
}

// parseSpctl reports whether `spctl -a -vv` output says "Notarized".
func parseSpctl(out string) string {
	if strings.Contains(out, "source=Notarized Developer ID") {
		return "yes"
	}
	return "no"
}

func appBundle(exe string) string {
	if i := strings.Index(exe, ".app/"); i >= 0 {
		return exe[:i+4]
	}
	return exe
}

func checkMac(p info) info {
	out, _ := combined(20*time.Second, "codesign", "-dvv", p.Path)
	r := parseCodesign(out)
	r.PID, r.Name, r.Path = p.PID, p.Name, p.Path
	if *notar && (r.Kind == "developer-id" || r.Kind == "app-store" || r.Kind == "development") {
		sp, _ := combined(20*time.Second, "spctl", "-a", "-vv", appBundle(p.Path))
		r.Notar = parseSpctl(sp)
		if r.Kind == "app-store" {
			r.Notar = "n/a"
		}
	}
	return r
}

// parsePS parses `ps -axo pid=,comm=` into processes with absolute paths.
func parsePS(out string) []info {
	var res []info
	for _, ln := range strings.Split(out, "\n") {
		ln = strings.TrimSpace(ln)
		sp := strings.IndexAny(ln, " \t")
		if sp < 0 {
			continue
		}
		pid, err := strconv.Atoi(ln[:sp])
		path := strings.TrimSpace(ln[sp:])
		if err != nil || !strings.HasPrefix(path, "/") {
			continue
		}
		res = append(res, info{PID: pid, Name: filepath.Base(path), Path: path})
	}
	return res
}

func collectMac() []info {
	out, err := run(15*time.Second, "ps", "-axo", "pid=,comm=")
	if err != nil {
		die("%v", err)
	}
	return checkAll(parsePS(out), checkMac)
}

// checkAll runs check() once per distinct executable path, in parallel, and fans results back out per pid.
func checkAll(procs []info, check func(info) info) []info {
	byPath := map[string]info{}
	var paths []string
	for _, p := range procs {
		if _, ok := byPath[p.Path]; !ok {
			byPath[p.Path] = p
			paths = append(paths, p.Path)
		}
	}
	results := map[string]info{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	ch := make(chan string)
	n := *jobs
	if n < 1 {
		n = 1
	}
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for path := range ch {
				r := check(byPath[path])
				mu.Lock()
				results[path] = r
				mu.Unlock()
			}
		}()
	}
	for _, p := range paths {
		ch <- p
	}
	close(ch)
	wg.Wait()
	res := make([]info, 0, len(procs))
	for _, p := range procs {
		r := results[p.Path]
		r.PID, r.Name, r.Path = p.PID, p.Name, p.Path
		res = append(res, r)
	}
	return res
}

// ═══ WINDOWS ═══

func cnOf(subject string) string {
	i := strings.Index(subject, "CN=")
	if i < 0 {
		return subject
	}
	s := subject[i+3:]
	if strings.HasPrefix(s, `"`) {
		if j := strings.Index(s[1:], `"`); j >= 0 {
			return s[1 : j+1]
		}
	}
	if j := strings.Index(s, ", "); j >= 0 {
		return s[:j]
	}
	return s
}

// parseAuthenticode parses CSV: "Id","Name","Path","Status","Subject".
func parseAuthenticode(out string) []info {
	rd := csv.NewReader(strings.NewReader(strings.ReplaceAll(out, "\r", "")))
	rd.FieldsPerRecord = -1
	recs, err := rd.ReadAll()
	if err != nil || len(recs) < 2 {
		return nil
	}
	var res []info
	for _, f := range recs[1:] {
		if len(f) < 5 {
			continue
		}
		pid, _ := strconv.Atoi(f[0])
		r := info{PID: pid, Name: f[1], Path: f[2], Signer: cnOf(f[4])}
		switch f[3] {
		case "Valid":
			r.Kind = "developer-id"
			if strings.Contains(f[4], "Microsoft") {
				r.Kind = "apple" // platform vendor
			}
		case "NotSigned":
			r.Kind, r.Signer = "unsigned", ""
		case "HashMismatch", "NotTrusted", "UnknownError", "NotSupportedFileFormat":
			r.Kind = "invalid"
			if f[3] == "NotSupportedFileFormat" {
				r.Kind = "unknown"
			}
		default:
			r.Kind = "other"
		}
		res = append(res, r)
	}
	return res
}

func collectWindows() []info {
	script := `Get-Process | Where-Object { $_.Path } | ForEach-Object { $s = Get-AuthenticodeSignature $_.Path; [pscustomobject]@{ Id=$_.Id; Name=$_.ProcessName; Path=$_.Path; Status=$s.Status; Subject=$s.SignerCertificate.Subject } } | ConvertTo-Csv -NoTypeInformation`
	out, err := run(120*time.Second, "powershell", "-NoProfile", "-Command", script)
	if err != nil {
		die("%v", err)
	}
	return parseAuthenticode(out)
}

// ═══ OUTPUT ═══

func main() {
	parse(help)
	var all []info
	switch runtime.GOOS {
	case "darwin":
		all = collectMac()
	case "windows":
		all = collectWindows()
	case "linux":
		unsupported("code-signing inspection (Linux has no standard for signing programs)")
	default:
		unsupported("this platform")
	}

	bad := func(k string) bool { return k == "unsigned" || k == "adhoc" || k == "invalid" }
	var sel []info
	total, system, badCount := len(all), 0, 0
	for _, r := range all {
		if r.Kind == "apple" {
			system++
		}
		if bad(r.Kind) {
			badCount++
		}
		if *pidF != 0 && r.PID != *pidF {
			continue
		}
		if *nameF != "" && !strings.Contains(strings.ToLower(r.Name+" "+r.Path), strings.ToLower(*nameF)) {
			continue
		}
		if *onlyBad && !bad(r.Kind) {
			continue
		}
		if r.Kind == "apple" && !*showAll && !*onlyBad && *pidF == 0 && *nameF == "" {
			continue
		}
		sel = append(sel, r)
	}
	sort.SliceStable(sel, func(i, j int) bool {
		ri, rj := rank(sel[i].Kind), rank(sel[j].Kind)
		if ri != rj {
			return ri < rj
		}
		return strings.ToLower(sel[i].Name) < strings.ToLower(sel[j].Name)
	})

	if len(sel) == 0 {
		fmt.Fprintln(os.Stderr, toolName+": nothing matches")
	} else {
		rows := make([][]string, 0, len(sel))
		for _, r := range sel {
			rows = append(rows, []string{strconv.Itoa(r.PID), trunc(r.Name, 28), colorKind(r.Kind), trunc(r.Signer, 40), r.Team, flags(r)})
		}
		table([]string{"PID", "PROCESS", "SIGNED BY", "SIGNER", "TEAM", "NOTES"}, rows, map[int]bool{0: true})
	}
	fmt.Fprintf(os.Stderr, "\n%d process(es) checked: %d system, %s unsigned/ad-hoc/invalid\n", total, system, badStr(badCount))
	if *onlyBad && badCount > 0 {
		os.Exit(1)
	}
}

func badStr(n int) string {
	if n == 0 {
		return green("0")
	}
	return red(strconv.Itoa(n))
}

func rank(k string) int {
	switch k {
	case "invalid":
		return 0
	case "unsigned":
		return 1
	case "adhoc":
		return 2
	case "development":
		return 3
	case "missing":
		return 3
	case "other", "unknown":
		return 4
	case "developer-id":
		return 5
	case "app-store":
		return 6
	}
	return 7
}

func colorKind(k string) string {
	switch k {
	case "invalid", "unsigned":
		return red(k)
	case "adhoc", "development", "missing":
		return yellow(k)
	case "developer-id", "app-store":
		return green(k)
	}
	return dim(k)
}

func flags(r info) string {
	var f []string
	if r.Hardened {
		f = append(f, "hardened")
	}
	switch r.Notar {
	case "yes":
		f = append(f, green("notarized"))
	case "no":
		f = append(f, yellow("not notarized"))
	}
	return strings.Join(f, ", ")
}
