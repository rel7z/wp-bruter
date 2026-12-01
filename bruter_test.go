package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/valyala/fasthttp"
)

// fakeWP serves the minimum WordPress login surface tryLogin needs.
func fakeWP(t *testing.T, goodPass string) *httptest.Server {
	t.Helper()
	const loginPage = `<html><form method="post" action="/wp-login.php">
<input name="log"><input name="pwd"><input name="wp-submit"></form></html>`

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/wp-login.php" && r.Method == http.MethodGet:
			http.SetCookie(w, &http.Cookie{Name: "wordpress_test_cookie", Value: "x"})
			fmt.Fprint(w, loginPage)
		case r.URL.Path == "/wp-login.php" && r.Method == http.MethodPost:
			if r.FormValue("pwd") == goodPass {
				http.SetCookie(w, &http.Cookie{Name: "wordpress_logged_in_abc123", Value: "secret"})
				http.Redirect(w, r, "/wp-admin/", http.StatusFound)
				return
			}
			fmt.Fprint(w, loginPage)
		case r.URL.Path == "/wp-admin/":
			fmt.Fprint(w, `<html><body class="wp-admin"><div id="wpbody-content">
<div id="adminmenu"></div></body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
}

func withTimeout(t *testing.T, seconds int) {
	t.Helper()
	old := *timeoutSec
	*timeoutSec = seconds
	httpClient = newHTTPClient()
	t.Cleanup(func() { *timeoutSec = old })
}

func TestTryLoginSuccessViaAuthCookie(t *testing.T) {
	srv := fakeWP(t, "s3cret")
	defer srv.Close()
	withTimeout(t, 5)

	j := &SiteJob{Site: srv.URL, quit: make(chan struct{})}
	outcome, detail := tryLogin(j, "admin", "s3cret")
	if outcome != outSuccess {
		t.Fatalf("want outSuccess, got %v (%s)", outcome, detail)
	}
}

func TestTryLoginFailure(t *testing.T) {
	srv := fakeWP(t, "s3cret")
	defer srv.Close()
	withTimeout(t, 5)

	j := &SiteJob{Site: srv.URL, quit: make(chan struct{})}
	outcome, detail := tryLogin(j, "admin", "wrong")
	if outcome != outFail {
		t.Fatalf("want outFail, got %v (%s)", outcome, detail)
	}
}

func TestHasAuthCookie(t *testing.T) {
	resp := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseResponse(resp)

	if hasAuthCookie(resp) {
		t.Fatal("empty response must not look authenticated")
	}

	resp.Header.Set("Set-Cookie", "wordpress_test_cookie=WP+Cookie+check")
	if hasAuthCookie(resp) {
		t.Fatal("test cookie must not look authenticated")
	}

	resp.Header.Set("Set-Cookie", "wordpress_logged_in_abc=user%7C123")
	if !hasAuthCookie(resp) {
		t.Fatal("logged-in cookie not detected")
	}
}

func TestSwapScheme(t *testing.T) {
	cases := map[string]string{
		"https://example.com": "http://example.com",
		"http://example.com":  "https://example.com",
		"example.com":         "",
	}
	for in, want := range cases {
		if got := swapScheme(in); got != want {
			t.Errorf("swapScheme(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCheckpointRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "progress.txt")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	old := progressOut
	progressOut = f

	markDone("https://a.example", "verified_success", 0)
	markDone("https://b.example", "attempt_limit", 150)
	markDone("https://c.example", "", 0)
	f.Close()
	progressOut = old

	// A legacy row written by an older version has no status column.
	if err := os.WriteFile(path, append([]byte("https://legacy.example\n"), mustRead(t, path)...), 0o600); err != nil {
		t.Fatal(err)
	}

	got := loadProgress(path)
	a, b, c, legacy := progressKey("https://a.example"), progressKey("https://b.example"), progressKey("https://c.example"), progressKey("https://legacy.example")
	if got[a].status != "verified_success" {
		t.Errorf("status not preserved: %q", got[a].status)
	}
	if got[b].offset != 150 {
		t.Errorf("offset not preserved: %d", got[b].offset)
	}
	if got[c].status != "done" {
		t.Errorf("empty status should fold to done, got %q", got[c].status)
	}
	if got[legacy].status != "done" {
		t.Errorf("legacy row should count as done, got %q", got[legacy].status)
	}
	// A row recorded over the http:// fallback must still match the https://
	// list entry, otherwise resume reprocesses every site on every phase.
	if _, ok := got[progressKey("http://a.example")]; !ok {
		t.Error("scheme must not take part in the resume key")
	}

	cases := map[string]bool{
		"verified_success":     false,
		"not_wordpress":        false,
		"done":                 false,
		"network_error":        true,
		"slow":                 true,
		"rate_limited":         true,
		"waf_cloudflare":       true,
		"attempt_limit":        true,
		"candidates_exhausted": false,
	}
	for status, want := range cases {
		if got := retryableStatus(status); got != want {
			t.Errorf("retryableStatus(%q) = %v, want %v", status, got, want)
		}
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// https is the only scheme now: a plain-HTTP server is dropped at pre-flight,
// without a fallback probe.
func TestQuickCheckHTTPSOnly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><form method="post" action="/wp-login.php">
<input name="log"><input name="pwd"></form></html>`)
	}))
	defer srv.Close()
	withTimeout(t, 3)

	busted := "https://" + strings.TrimPrefix(srv.URL, "http://")
	if _, reason, _ := quickCheckRetry(busted); reason != "network_error" {
		t.Fatalf("plain http server under https must be dropped, got %q", reason)
	}
}

// Every list entry is forced to https, whatever scheme or none it carried.
func TestNormalizeSiteForcesHTTPS(t *testing.T) {
	for _, in := range []string{"http://example.com/", "https://example.com", "example.com/"} {
		if got := normalizeSite(in); got != "https://example.com" {
			t.Errorf("normalizeSite(%q) = %q", in, got)
		}
	}
}

// TestEnumerateUsersNoRace fails under -race if wg.Wait returns before the
// enumeration goroutines stop appending.
func TestEnumerateUsersNoRace(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/wp-json/wp/v2/users":
			fmt.Fprint(w, `[{"slug":"alice"},{"slug":"bob"}]`)
		case "/index.php":
			fmt.Fprint(w, `[{"slug":"carol"}]`)
		default:
			http.Redirect(w, r, "/author/dave/", http.StatusFound)
		}
	}))
	defer srv.Close()
	withTimeout(t, 5)

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got := enumerateUsers(srv.URL); len(got) == 0 {
				t.Error("expected at least one user")
			}
		}()
	}
	wg.Wait()
}

// A themed login page that links to "Dashboard" must not be mistaken for an
// authenticated page when the password is wrong.
func TestNoFalsePositiveOnDashboardLoginPage(t *testing.T) {
	const loginPage = `<html><body><p><a href="/wp-admin/">Go to Dashboard</a></p>
<form method="post" action="/wp-login.php">
<input name="log"><input name="pwd"><input name="wp-submit"></form></body></html>`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, loginPage) // always 200 login page, never sets a cookie
	}))
	defer srv.Close()
	withTimeout(t, 5)

	j := &SiteJob{Site: srv.URL, quit: make(chan struct{})}
	if outcome, _ := tryLogin(j, "admin", "admin"); outcome != outFail {
		t.Fatalf("login page with a Dashboard link must not verify, got %v", outcome)
	}
}

// Some plugins answer a successful login with a 200 dashboard instead of a
// redirect and without a core cookie.
func TestDirect200AdminPage(t *testing.T) {
	const adminPage = `<html><body><div id="wpadminbar"></div>
<div id="adminmenu"></div><div id="wpbody-content">hi</div></body></html>`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			fmt.Fprint(w, adminPage)
			return
		}
		fmt.Fprint(w, `<html><form method="post"><input name="log"><input name="pwd"></form></html>`)
	}))
	defer srv.Close()
	withTimeout(t, 5)

	j := &SiteJob{Site: srv.URL, quit: make(chan struct{})}
	if outcome, _ := tryLogin(j, "admin", "right"); outcome != outSuccess {
		t.Fatalf("direct 200 admin page must verify, got %v", outcome)
	}
}

func TestReadWordsKeepsLeadingHashWords(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/words.txt"
	// Leading-# words are skipped by the comment rule, but whitespace is split.
	os.WriteFile(path, []byte("one\ntwo three\n\n# comment\n"), 0o600)
	got, err := readWords(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[2] != "three" {
		t.Fatalf("unexpected words: %v", got)
	}
}

// A success must win over a transient stop reason recorded concurrently by
// other in-flight attempts, otherwise a cracked site is re-queued on resume.
func TestOutcomePrefersSuccess(t *testing.T) {
	j := &SiteJob{quit: make(chan struct{})}
	j.cracked.Store(true)
	j.stop("network_error")
	if got := j.outcome(); got != "verified_success" {
		t.Fatalf("outcome = %q, want verified_success", got)
	}
}

// One attempt must be one POST, carrying the session cookie collected during
// the pre-flight check.
func TestAttemptReusesSessionWithSingleRequest(t *testing.T) {
	var mu sync.Mutex
	var requests, posts int
	var seenCookie string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests++
		mu.Unlock()
		if r.Method == http.MethodPost {
			posts++
			seenCookie = r.Header.Get("Cookie")
			http.SetCookie(w, &http.Cookie{Name: "wordpress_logged_in_x", Value: "1", Path: "/"})
			http.Redirect(w, r, "/wp-admin/", http.StatusFound)
			return
		}
		if r.URL.Path == "/wp-admin/" {
			fmt.Fprint(w, `<html><body><div id="wpbody-content"></div><div id="adminmenu"></div></body></html>`)
			return
		}
		fmt.Fprint(w, `<html><form method="post"><input name="log"><input name="pwd"></form></html>`)
	}))
	defer srv.Close()
	withTimeout(t, 5)

	j := &SiteJob{Site: srv.URL, Cookies: "PHPSESSID=abc", quit: make(chan struct{})}
	if outcome, _ := tryLogin(j, "admin", "x"); outcome != outSuccess {
		t.Fatalf("want success, got %v", outcome)
	}
	mu.Lock()
	defer mu.Unlock()
	if posts != 1 {
		t.Errorf("attempt made %d POSTs, want 1", posts)
	}
	if requests > 2 { // one POST plus at most one verification GET
		t.Errorf("attempt made %d requests, want <= 2", requests)
	}
	if !strings.Contains(seenCookie, "PHPSESSID=abc") {
		t.Errorf("session cookie not forwarded: %q", seenCookie)
	}
}

// SiteGround-style failures send an empty, already-expired logged-in cookie.
func TestHasAuthCookieIgnoresClearedCookie(t *testing.T) {
	resp := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseResponse(resp)

	resp.Header.Add("Set-Cookie", "wordpress_logged_in_abc=+; expires=Sun, 16-Nov-2025 18:59:03 GMT; Max-Age=-31536000; path=/")
	if hasAuthCookie(resp) {
		t.Fatal("cleared/expired cookie must not count as authenticated")
	}

	resp.Reset()
	resp.Header.Add("Set-Cookie", "wordpress_logged_in_abc=admin%7C1; path=/; HttpOnly")
	if !hasAuthCookie(resp) {
		t.Fatal("live cookie not detected")
	}
}

// A resumed breadth pass starts at the stored offset and only feeds the
// remaining budget of the absolute attempt cap.
func TestFeedAttemptsOffsetAndLimit(t *testing.T) {
	oldQ, oldMax := attemptQueue, *maxAttempts
	attemptQueue = make(chan *Attempt, 16)
	*maxAttempts = 5
	defer func() { attemptQueue = oldQ; *maxAttempts = oldMax }()

	j := &SiteJob{
		Users:     []string{"u"},
		Passwords: []string{"p1", "p2", "p3", "p4", "p5"},
		Offset:    2,
		quit:      make(chan struct{}),
	}
	feedAttempts(j)
	close(attemptQueue)

	var got []string
	for a := range attemptQueue {
		got = append(got, a.Pass)
	}
	if strings.Join(got, ",") != "p3,p4,p5" {
		t.Fatalf("fed %v, want [p3 p4 p5]", got)
	}
	if j.outcome() != "attempt_limit" {
		t.Fatalf("outcome = %q, want attempt_limit", j.outcome())
	}
}

// Candidate order must be stable across runs, otherwise a stored offset points
// somewhere else.
func TestPasswordOrderIsDeterministic(t *testing.T) {
	a := generateSitePasswords([]string{"p1", "p2", "p3", "p4", "p5", "p6", "p7"}, "https://example.com", []string{"admin"})
	b := generateSitePasswords([]string{"p1", "p2", "p3", "p4", "p5", "p6", "p7"}, "https://example.com", []string{"admin"})
	if strings.Join(a, "\x00") != strings.Join(b, "\x00") {
		t.Fatal("candidate order changed between generations")
	}
}

// A big themed login page can carry admin markers near the top while the
// password field sits past any 32 KB sample; it must still count as a login.
func Test200LoginPageWithPasswordFieldBeyondSample(t *testing.T) {
	body := strings.Repeat("filler ", 6000) + `<div id="adminmenu"></div>` +
		strings.Repeat("filler ", 6000) + `<input name="pwd">`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, body)
	}))
	defer srv.Close()
	withTimeout(t, 5)

	j := &SiteJob{Site: srv.URL, quit: make(chan struct{})}
	if outcome, _ := tryLogin(j, "admin", "wrong"); outcome != outFail {
		t.Fatalf("login page with a pwd field must not verify, got %v", outcome)
	}
}

// A custom login plugin answers a *failed* login with
// /login/?redirect_to=...wp-admin/ — the query alone must not look like an
// admin redirect.
func TestAdminPathIgnoresQueryString(t *testing.T) {
	for _, tc := range []struct {
		url  string
		want bool
	}{
		{"https://x.test/wp-admin/", true},
		{"https://x.test/wp-admin/index.php", true},
		{"https://x.test/login/?redirect_to=https%3A%2F%2Fx.test%2Fwp-admin%2F&bc-message=invalid_username", false},
		{"https://x.test/wp-login.php?redirect_to=/wp-admin/", false},
		{"/wp-admin/", true},
		{"", false},
	} {
		if got := adminPath(tc.url); got != tc.want {
			t.Errorf("adminPath(%q) = %v, want %v", tc.url, got, tc.want)
		}
	}
}

// The login form loads wp-admin core CSS, so wpadminbar/admin-bar/dashboard are
// not proof; only real admin markup is.
func TestAdminMarkersRejectLoginPage(t *testing.T) {
	login := []byte(`<html><style>#wpadminbar{}</style><body><div id="wpadminbar"></div><form><input name="pwd"></form></body></html>`)
	if hasAdminMarkers(login) {
		t.Fatal("login page markers must not count as admin content")
	}
	if !hasPasswordField(login) {
		t.Fatal("login form must be detected by its pwd field")
	}
	admin := []byte(`<body><div id="adminmenu"></div><div id="wpbody-content"></div></body>`)
	if !hasAdminMarkers(admin) {
		t.Fatal("admin page must be detected")
	}
	if hasPasswordField(admin) {
		t.Fatal("admin page has no pwd field")
	}
}

// The marker must count unique list entries, match across schemes, and treat a
// retried (network) row as not done.
func TestStatusSnapshot(t *testing.T) {
	dir := t.TempDir()
	sites := filepath.Join(dir, "sites.txt")
	progress := filepath.Join(dir, "progress.txt")
	if err := os.WriteFile(sites, []byte("https://a.example/\nhttps://b.example\nhttps://c.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(progress, []byte(
		"http://a.example\tverified_success\nhttps://b.example\tnot_wordpress\nhttp://c.example\tnetwork_error\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldStatus := *statusFile
	*statusFile = ""
	defer func() { *statusFile = oldStatus }()

	writeStatusSnapshot(sites, progress, "running")
	data, err := os.ReadFile(filepath.Join(dir, "status.txt"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"state=running", "done=2", "total=3", "remaining=1"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("status missing %q:\n%s", want, data)
		}
	}
}

// Control commands run from an arbitrary cwd; without flags they must target
// the installed ledger, not ./progress.txt beside SSH's landing directory.
func TestControlPathsDefaultToInstall(t *testing.T) {
	sites, progress := controlPaths()
	if sites != installDir+"/wordpress.txt" || progress != installDir+"/progress.txt" {
		t.Fatalf("controlPaths = %q, %q", sites, progress)
	}
}
