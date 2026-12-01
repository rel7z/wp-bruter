package main

// Lifecycle control: ./wp-bruter start | stop | restart | status
//
// These run before the supervisor and work from anywhere on the box. start
// installs first when the copy is not the /opt one, so a fresh worker is one
// command. stop is deliberate about every moving part: service, watchdog cron,
// run.sh and any orphan binary.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func isControlCommand(name string) bool {
	switch strings.ToLower(name) {
	case "start", "stop", "restart", "status", "p2s":
		return true
	}
	return false
}

func runControl(cmd string) {
	switch strings.ToLower(cmd) {
	case "start":
		controlStart()
	case "stop":
		controlStop()
	case "restart":
		controlStop()
		controlStart()
	case "status":
		controlStatus()
	case "p2s":
		runP2S()
	}
}

func controlStart() {
	if os.Getuid() != 0 {
		self := mustExe()
		fmt.Fprintf(os.Stderr, "Need root. Run:\n  sudo %s start\n", self)
		os.Exit(1)
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		fmt.Fprintln(os.Stderr, "systemctl not found; run ./wp-bruter in the foreground instead")
		os.Exit(1)
	}

	self := mustExe()
	if !isInstalledCopy() {
		sites, err := resolveList()
		if err != nil {
			fmt.Fprintf(os.Stderr, "✗ %v\n", err)
			os.Exit(1)
		}
		if sites, err = filepath.Abs(sites); err != nil {
			fmt.Fprintf(os.Stderr, "cannot resolve list path: %v\n", err)
			os.Exit(1)
		}
		if err := establishInstall(self, sites); err != nil {
			fmt.Fprintf(os.Stderr, "✗ %v\n", err)
			os.Exit(1)
		}
	}
	removeDone()
	if err := startService(); err != nil {
		fmt.Fprintf(os.Stderr, "✗ %v\n", err)
		os.Exit(1)
	}
	controlStatus()
}

func controlStop() {
	if os.Getuid() != 0 {
		self := mustExe()
		fmt.Fprintf(os.Stderr, "Need root. Run:\n  sudo %s stop\n", self)
		os.Exit(1)
	}

	exec.Command("systemctl", "stop", "wp-bruter.service").Run()
	os.Remove("/etc/cron.d/wp-bruter")
	exec.Command("pkill", "-f", "^/bin/bash ./run[.]sh").Run()
	// `pkill -x wp-bruter` also matches the control process itself, so the
	// remaining copies are signalled by PID with our own PID skipped.
	signalOthers(syscall.SIGTERM)
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) && len(otherPIDs()) > 0 {
		time.Sleep(500 * time.Millisecond)
	}
	signalOthers(syscall.SIGKILL)
	sites, progress := controlPaths()
	writeStatusSnapshot(sites, progress, "stopped")
	fmt.Println("stopped")
}

// otherPIDs lists live wp-bruter processes except this control process.
func otherPIDs() []int {
	out, err := exec.Command("pgrep", "-x", "wp-bruter").Output()
	if err != nil {
		return nil
	}
	self := os.Getpid()
	var pids []int
	for _, field := range strings.Fields(string(out)) {
		pid, err := strconv.Atoi(field)
		if err == nil && pid != self {
			pids = append(pids, pid)
		}
	}
	return pids
}

func signalOthers(sig syscall.Signal) {
	for _, pid := range otherPIDs() {
		_ = syscall.Kill(pid, sig)
	}
}

func controlStatus() {
	sites, progress := controlPaths()
	path := statusPath(progress)
	data, err := os.ReadFile(path)
	if err != nil {
		active, _ := exec.Command("systemctl", "is-active", "wp-bruter.service").Output()
		fmt.Printf("no status marker yet (service=%s)\n", strings.TrimSpace(string(active)))
		return
	}
	fields := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			fields[k] = v
		}
	}
	fmt.Printf("progress: %s / %s (%s%%) — %s\n",
		fields["done"], fields["total"], fields["pct"], fields["state"])
	fmt.Printf("workers=%s avg=%sms load=%s phase=%s shells=%s\n",
		fields["workers"], fields["avg_ms"], fields["load"], fields["phase"], fields["shells"])
	active, _ := exec.Command("systemctl", "is-active", "wp-bruter.service").Output()
	fmt.Printf("service=%s updated=%s\n", strings.TrimSpace(string(active)), fields["updated"])
	_ = sites
}

// controlPaths resolves the ledger paths for control commands. Flags win;
// otherwise the installed copy is used, because `wp-bruter status` runs from
// whatever directory SSH lands in.
func controlPaths() (sites, progress string) {
	sites, progress = *sitesFile, *progressFile
	if !flagSet("sites") {
		sites = filepath.Join(installDir, "wordpress.txt")
	}
	if !flagSet("progress") {
		progress = filepath.Join(installDir, "progress.txt")
	}
	return sites, progress
}

var _ = syscall.SIGTERM
