package relay

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byke-project/bridge/protocol"
)

// Fake cookies: never real ones.
const (
	fakeSid     = "fake-sid-0123456789"
	fakeRotated = "fake-sid-rotated-0123"
)

var cookieClock = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func jarOf(t *testing.T, value string, hosts ...string) *cookieJar {
	t.Helper()
	j, err := newCookieJar("SITE", "BYKE_BRIDGE_SECRET_SITE", value, "", hosts, len(hosts), cookieClock)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := j.open(cookieClock); err != nil {
		t.Fatal(err)
	}
	return j
}

func describe(cs []cookie) string {
	var out []string
	for _, c := range cs {
		s := fmt.Sprintf("%s=%s %s%s", c.Name, c.Value, map[bool]string{true: "", false: "."}[c.HostOnly], c.Domain)
		s += " " + c.Path
		if c.Secure {
			s += " secure"
		}
		if c.HTTPOnly {
			s += " httponly"
		}
		if !c.Expires.IsZero() {
			s += " " + c.Expires.Format(time.RFC3339Nano)
		}
		out = append(out, s)
	}
	return strings.Join(out, " | ")
}

// Each export format a user may have: a browser extension's JSON, a Playwright storageState, a cookies.txt, a header.
func TestCookiesFromEachExportFormat(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		hosts       []string
		want        string
		leftOut     int
	}{
		{"an extension's JSON (expirationDate, hostOnly, session)", `[
			{"domain":".example.com","expirationDate":1893456000.5,"hostOnly":false,"httpOnly":true,"name":"sid","path":"/",
			 "sameSite":"lax","secure":true,"session":false,"storeId":"0","value":"fake-sid-0123456789"},
			{"domain":"app.example.com","hostOnly":true,"name":"lang","path":"/","secure":false,"session":true,"value":"en",
			 "expirationDate":1893456000},
			{"domain":".other.example","name":"elsewhere","value":"x","path":"/","expirationDate":1893456000}]`,
			[]string{"app.example.com"},
			"sid=fake-sid-0123456789 .example.com / secure httponly 2030-01-01T00:00:00.5Z | lang=en app.example.com /", 1},
		{"an extension's JSON (expires as seconds, milliseconds or a date; no hostOnly)", `[
			{"name":"a","value":"1","domain":"app.example.com","expires":1893456000},
			{"name":"b","value":"2","domain":".example.com","path":"/x","expires":1893456000000},
			{"name":"c","value":"3","domain":"app.example.com","expires":"2030-01-01T00:00:00Z"},
			{"name":"d","value":"4","domain":"app.example.com","expiry":1893456000}]`,
			[]string{"app.example.com"},
			"a=1 app.example.com / 2030-01-01T00:00:00Z | b=2 .example.com /x 2030-01-01T00:00:00Z | " +
				"c=3 app.example.com / 2030-01-01T00:00:00Z | d=4 app.example.com / 2030-01-01T00:00:00Z", 0},
		{"a Playwright storageState", `{"cookies":[
			{"name":"sid","value":"fake-sid-0123456789","domain":".example.com","path":"/app","expires":-1,"httpOnly":true,
			 "secure":true,"sameSite":"Lax"},
			{"name":"gone","value":"old","domain":"app.example.com","path":"/","expires":1700000000}],
			"origins":[{"origin":"https://app.example.com","localStorage":[]}]}`,
			[]string{"app.example.com"}, "sid=fake-sid-0123456789 .example.com /app secure httponly", 0},
		{"a Netscape cookies.txt", "# Netscape HTTP Cookie File\r\n# a comment\r\n\r\n" +
			".example.com\tTRUE\t/\tTRUE\t1893456000\tsid\tfake-sid-0123456789\r\n" +
			"#HttpOnly_app.example.com\tFALSE\t/account\tFALSE\t0\ttoken\tfake-token-0123456789\n" +
			"app.example.com\tFALSE\t/\tFALSE\t0\tempty\t\n" +
			"app.example.com\tFALSE\t/\tFALSE\t0\ttrimmed\n",
			[]string{"app.example.com"},
			"sid=fake-sid-0123456789 .example.com / secure 2030-01-01T00:00:00Z | token=fake-token-0123456789 app.example.com " +
				"/account httponly | empty= app.example.com / | trimmed= app.example.com /", 0},
		{"a Cookie header, on its one host", "Cookie: sid=fake-sid-0123456789; lang=en ;", []string{"app.example.com"},
			"sid=fake-sid-0123456789 app.example.com / | lang=en app.example.com /", 0},
		{"a bare name=value", "sid=fake-sid-0123456789", []string{"app.example.com"}, "sid=fake-sid-0123456789 app.example.com /", 0},
	} {
		j, err := newCookieJar("SITE", "BYKE_BRIDGE_SECRET_SITE", tc.value, "", tc.hosts, len(tc.hosts), cookieClock)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if got := describe(j.seed); got != tc.want || j.leftOut != tc.leftOut {
			t.Errorf("%s:\n got %s (left out %d)\nwant %s (left out %d)", tc.name, got, j.leftOut, tc.want, tc.leftOut)
		}
	}
}

// A cookies credential the relay can't read stops it, saying why in words that never quote the value.
func TestBadCookiesCredentialsStopTheRelayWithAClearError(t *testing.T) {
	base := func(extra map[string]string) map[string]string {
		m := map[string]string{
			"BYKE_BRIDGE_SECRETS":           "SITE",
			"BYKE_BRIDGE_SECRET_SITE":       "sid=fake-secret-value-0123",
			"BYKE_BRIDGE_SECRET_SITE_TYPE":  "cookies",
			"BYKE_BRIDGE_SECRET_SITE_HOSTS": "app.example.com:443",
		}
		for k, v := range extra {
			if v == "-" {
				delete(m, k)
			} else {
				m[k] = v
			}
		}
		return m
	}
	value := func(v string) map[string]string { return base(map[string]string{"BYKE_BRIDGE_SECRET_SITE": v}) }
	var many []string
	for i := range 301 {
		many = append(many, fmt.Sprintf("c%d=fake-secret-value", i))
	}
	const unreadable = "credential SITE: its value is not cookies the relay can read (a browser extension's JSON export, a " +
		"Playwright storageState, a cookies.txt, or name=value; …): "
	for _, tc := range []struct {
		name  string
		env   map[string]string
		exact bool
		want  string
	}{
		{"an unknown type", base(map[string]string{"BYKE_BRIDGE_SECRET_SITE_TYPE": "cookie"}), true,
			`credential SITE: BYKE_BRIDGE_SECRET_SITE_TYPE is token or cookies, not "cookie"`},
		{"a header other than Cookie", base(map[string]string{"BYKE_BRIDGE_SECRET_SITE_HEADERS": "Cookie,Authorization"}), true,
			"credential SITE: a cookies credential is filled into Cookie only, and BYKE_BRIDGE_SECRET_SITE_HEADERS names Authorization"},
		{"a jar file for a token", base(map[string]string{"BYKE_BRIDGE_SECRET_SITE_TYPE": "-", "BYKE_BRIDGE_SECRET_SITE_JAR_FILE": "/x"}), true,
			"credential SITE: BYKE_BRIDGE_SECRET_SITE_JAR_FILE keeps a cookies credential's cookies, and its " +
				"BYKE_BRIDGE_SECRET_SITE_TYPE is token"},
		{"JSON that isn't", value(`[{"name":"sid","value":"fake-secret-value-0123",}]`), true, unreadable + "it is not valid JSON (at byte 49)"},
		{"a field of the wrong kind", value(`[{"name":"sid","value":"fake-secret-value-0123","domain":"app.example.com","secure":"yes"}]`),
			true, unreadable + "cookie #1's secure is not a bool"},
		{"a storageState field of the wrong kind", value(`{"cookies":[{"name":"a","value":"1","domain":"app.example.com"},{"name":2}]}`),
			true, unreadable + "cookie #2's name is not a string"},
		{"an expiry that isn't one", value(`[{"name":"sid","value":"fake-secret-value-0123","domain":"app.example.com","expires":"soon"}]`),
			true, unreadable + "cookie #1's expiry is neither seconds since 1970 nor a date"},
		{"a cookie without a domain", value(`[{"name":"sid","value":"fake-secret-value-0123"}]`), true, unreadable + "cookie #1 has no domain"},
		{"an object that isn't a storageState", value(`{"origins":[]}`), true,
			unreadable + `it is a JSON object without "cookies" (a Playwright storageState has them)`},
		{"a cookies.txt line short of fields", value("app.example.com\tFALSE\t/\tsid-fake-secret-value-0123"), true,
			unreadable + "line 1 of the cookies.txt has 4 tab-separated fields, not 7"},
		{"a cookies.txt with a bad flag", value("app.example.com\tYES\t/\tFALSE\t0\tsid\tfake-secret-value-0123"), true,
			unreadable + "line 1 of the cookies.txt: its 2nd and 4th fields are TRUE or FALSE"},
		{"a header part that isn't name=value", value("sid=fake-secret-value-0123; fake-secret-value-0123"), true,
			unreadable + "its part 2 is not name=value"},
		{"a value with a line break", value(`[{"name":"sid","value":"fake-secret\nvalue-0123","domain":"app.example.com"}]`), true,
			"credential SITE: the cookie sid's value holds a control character or a ;"},
		{"a name that isn't a token", value(`[{"name":"s id","value":"fake-secret-value-0123","domain":"app.example.com"}]`), true,
			"credential SITE: a cookie's name is not a token"},
		{"a cookie over 4 KB", value("sid=fake-secret-value-0123" + strings.Repeat("x", 4096)), true,
			"credential SITE: the cookie sid is larger than 4 KB (its name and value)"},
		{"none for its hosts", value(`[{"name":"sid","value":"fake-secret-value-0123","domain":".other.example"}]`), true,
			"credential SITE: none of its 1 cookies is for its hosts (app.example.com), or each has expired"},
		{"over 300 for its hosts", value(strings.Join(many, "; ")), true, "credential SITE: it holds 301 cookies for its hosts, at most 300"},
		{"an empty value", value("  "), true, unreadable + "it is empty"},
		{"an unreadable value file", base(map[string]string{"BYKE_BRIDGE_SECRET_SITE": "-", "BYKE_BRIDGE_SECRET_SITE_FILE": "/x"}),
			false, "BYKE_BRIDGE_SECRET_SITE_FILE could not be read"},
		{"two jars in one file", base(map[string]string{"BYKE_BRIDGE_SECRETS": "SITE,OTHER", "BYKE_BRIDGE_SECRET_SITE_JAR_FILE": "/j/a.json",
			"BYKE_BRIDGE_SECRET_OTHER": "a=fake-secret-value-0123", "BYKE_BRIDGE_SECRET_OTHER_TYPE": "COOKIES",
			"BYKE_BRIDGE_SECRET_OTHER_HOSTS": "app.example.com:443", "BYKE_BRIDGE_SECRET_OTHER_JAR_FILE": "/j/./a.json"}), true,
			"credentials SITE and OTHER keep their cookies in the same jar file (_JAR_FILE): give each its own"},
	} {
		_, err := SecretsFromEnv(envOf(tc.env), noFiles)
		switch {
		case err == nil:
			t.Errorf("%s: no error", tc.name)
		case tc.exact && err.Error() != tc.want, !tc.exact && !strings.Contains(err.Error(), tc.want):
			t.Errorf("%s:\n got %v\nwant %s", tc.name, err, tc.want)
		case strings.Contains(err.Error(), "fake-secret"):
			t.Errorf("%s: the error shows the value: %v", tc.name, err)
		}
	}

	// The type in any case; Cookie in any case; a short value or a multi-line one is fine for cookies.
	got, err := SecretsFromEnv(envOf(base(map[string]string{"BYKE_BRIDGE_SECRET_SITE_TYPE": "Cookies",
		"BYKE_BRIDGE_SECRET_SITE_HEADERS": "cookie", "BYKE_BRIDGE_SECRET_SITE": "# Netscape HTTP Cookie File\n" +
			"app.example.com\tFALSE\t/\tTRUE\t0\ts\t1\n"})), noFiles)
	if err != nil || len(got) != 1 || got[0].Type != "Cookies" {
		t.Fatalf("a good one: %+v %v", got, err)
	}
	held, infos, err := compileSecrets(got)
	if err != nil || held["SITE"].jar == nil || infos[0].Type != "cookies" || strings.Join(infos[0].Headers, ",") != "cookie" {
		t.Fatalf("compiled: %+v %v", infos, err)
	}
	// No _HEADERS: Cookie.
	got, _ = SecretsFromEnv(envOf(base(nil)), noFiles)
	if _, infos, _ := compileSecrets(got); strings.Join(infos[0].Headers, ",") != "Cookie" {
		t.Fatalf("its default header: %+v", infos)
	}
}

// Which cookies go with a request: RFC 6265's domain, path, secure and expiry rules, longer paths first.
func TestTheCookiesARequestCarries(t *testing.T) {
	j := jarOf(t, ".example.com\tTRUE\t/\tFALSE\t0\tdom\tfake-dom-0123456789\n"+
		"app.example.com\tFALSE\t/\tFALSE\t0\thost\tfake-host-0123456789\n"+
		".example.com\tTRUE\t/docs\tFALSE\t0\tdocs\tfake-docs-0123456789\n"+
		".example.com\tTRUE\t/docs/\tFALSE\t0\tslash\tfake-slash-0123456789\n"+
		".example.com\tTRUE\t/\tTRUE\t0\tsec\tfake-sec-0123456789\n"+
		".example.com\tTRUE\t/\tFALSE\t"+fmt.Sprint(cookieClock.Add(time.Hour).Unix())+"\thour\t1\n",
		"example.com", "app.example.com", "api.example.com", "10.0.0.7")
	at := cookieClock
	for _, tc := range []struct{ url, want string }{
		{"https://app.example.com/", "dom=fake-dom-0123456789; host=fake-host-0123456789; sec=fake-sec-0123456789; hour=1"},
		{"http://app.example.com/", "dom=fake-dom-0123456789; host=fake-host-0123456789; hour=1"},
		{"https://api.example.com/", "dom=fake-dom-0123456789; sec=fake-sec-0123456789; hour=1"},
		{"https://APP.Example.com./x", "dom=fake-dom-0123456789; host=fake-host-0123456789; sec=fake-sec-0123456789; hour=1"},
		{"https://example.com/docs", "docs=fake-docs-0123456789; dom=fake-dom-0123456789; sec=fake-sec-0123456789; hour=1"},
		{"https://example.com/docs/a", "slash=fake-slash-0123456789; docs=fake-docs-0123456789; dom=fake-dom-0123456789; " +
			"sec=fake-sec-0123456789; hour=1"},
		{"https://example.com/docsx", "dom=fake-dom-0123456789; sec=fake-sec-0123456789; hour=1"},
		{"https://deep.app.example.com/", "dom=fake-dom-0123456789; sec=fake-sec-0123456789; hour=1"},
		{"https://notexample.com/", ""},
		{"https://10.0.0.7/", ""},
	} {
		if got := hdr(j, mustURL(t, tc.url), at); got != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", tc.url, got, tc.want)
		}
	}
	// Past its expiry, a cookie is not sent; one set later goes after older ones of the same path.
	at = cookieClock.Add(2 * time.Hour)
	j.update(mustURL(t, "https://app.example.com/"), []string{"late=fake-late-0123456789; Path=/"}, at)
	if got := hdr(j, mustURL(t, "https://app.example.com/"), at); got !=
		"dom=fake-dom-0123456789; host=fake-host-0123456789; sec=fake-sec-0123456789; late=fake-late-0123456789" {
		t.Fatalf("after an hour: %s", got)
	}
}

// What an answer sets updates the jar as RFC 6265 says; a cookie for elsewhere, or one that breaks a rule, is refused.
func TestSetCookieUpdatesTheJar(t *testing.T) {
	j := jarOf(t, "app.example.com\tFALSE\t/\tFALSE\t0\tsid\t"+fakeSid+"\napi.example.com\tFALSE\t/\tFALSE\t0\tsid\t"+fakeSid,
		"app.example.com", "api.example.com")
	login := mustURL(t, "https://app.example.com/account/login")
	home := mustURL(t, "https://app.example.com/")
	at := cookieClock.Add(time.Minute)
	set := func(u *url.URL, lines ...string) (bool, bool, []cookieNote) { return j.update(u, lines, at) }

	if changed, forms, notes := set(login, "sid="+fakeRotated+"; Path=/; Secure; HttpOnly"); !changed || !forms || notes != nil {
		t.Fatalf("a rotated session: %v %v %v", changed, forms, notes)
	}
	if got := hdr(j, home, at); got != "sid="+fakeRotated {
		t.Fatalf("replaced in place: %s", got)
	}
	j.mu.Lock()
	created := j.cookies[0].Created
	j.mu.Unlock()
	if !created.Equal(cookieClock) {
		t.Fatalf("a replaced cookie keeps its creation time: %v", created)
	}
	if changed, _, _ := set(login, "sid="+fakeRotated+"; Path=/; Secure; HttpOnly"); changed {
		t.Fatal("set again as it was: no change")
	}
	if changed, forms, _ := set(login, "sid="+fakeRotated+"; Path=/; Secure; HttpOnly; Max-Age=600"); !changed || forms {
		t.Fatalf("a new expiry, the same value: %v %v", changed, forms)
	}
	set(login, "pref=dark", `wide="fake-wide-0123456789"; Domain=.Example.com; Path=/`,
		"short=fake-short-0123456; Path=/; Max-Age=60",
		"both=fake-both-01234567; Path=/; Max-Age=3600; Expires=Thu, 01 Jan 2015 00:00:00 GMT",
		"dated=fake-dated-0123456; Path=/; Expires="+at.Add(time.Hour).Format(http.TimeFormat),
		"oldstyle=fake-old-01234567; Path=/; Expires=Monday, 01-Jan-35 00:00:00 GMT")
	if got := hdr(j, mustURL(t, "https://app.example.com/account/x"), at); got != "pref=dark; sid="+fakeRotated+
		`; wide="fake-wide-0123456789"; short=fake-short-0123456; both=fake-both-01234567; dated=fake-dated-0123456; oldstyle=fake-old-01234567` {
		t.Fatalf("set: %s", got)
	}
	if got := hdr(j, mustURL(t, "https://api.example.com/"), at); got != `sid=fake-sid-0123456789; wide="fake-wide-0123456789"` {
		t.Fatalf("a domain cookie reaches the other host, the default path /account does not: %s", got)
	}
	later := at.Add(61 * time.Second)
	if got := hdr(j, home, later); strings.Contains(got, "short=") || !strings.Contains(got, "both=") || !strings.Contains(got, "dated=") {
		t.Fatalf("Max-Age 60, a minute later (Max-Age before Expires): %s", got)
	}
	if got := hdr(j, home, at.Add(2*time.Hour)); strings.Contains(got, "both=") || strings.Contains(got, "dated=") ||
		!strings.Contains(got, "oldstyle=") {
		t.Fatalf("two hours later: %s", got)
	}

	// Deleted: Max-Age=0, a past Expires; only the cookie of that name, domain and path.
	if changed, forms, _ := set(login, "pref=; Max-Age=0", "wide=; Domain=example.com; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
		"sid=; Path=/elsewhere; Max-Age=0"); !changed || forms {
		t.Fatal("deletions change the jar; the values they let go are still scrubbed")
	}
	if vals, _ := j.scrubValues(); !contains(vals, "fake-wide-0123456789") || !contains(vals, fakeSid) || !contains(vals, fakeRotated) {
		t.Fatalf("scrubbed: the seed's value, the values held, and those let go: %q", vals)
	}
	if got := hdr(j, mustURL(t, "https://app.example.com/account/x"), at); strings.Contains(got, "pref=") || strings.Contains(got, "wide=") ||
		!strings.Contains(got, "sid="+fakeRotated) {
		t.Fatalf("after deleting: %s", got)
	}

	// Refused: each logged by name and why, the jar unchanged.
	before := hdr(j, home, at)
	for _, tc := range []struct {
		u    *url.URL
		line string
		why  string
	}{
		{login, "evil=fake-evil-0123456789; Domain=other.example", "its Domain (other.example) is neither app.example.com nor a domain above it"},
		{login, "deep=fake-deep-0123456789; Domain=deep.app.example.com", "its Domain (deep.app.example.com) is neither app.example.com nor a domain above it"},
		{login, "tld=fake-tld-0123456789; Domain=com", "its Domain (com) is a public suffix: a cookie for every site under it is refused"},
		{mustURL(t, "http://app.example.com/"), "sec=fake-sec-0123456789; Secure", "it is Secure, and came over http://"},
		{login, "big=" + strings.Repeat("x", 4096), "it is larger than 4 KB (its name and value)"},
		{login, "__Host-x=1; Domain=example.com; Secure; Path=/", "a __Host- cookie must be Secure, come over https://, and have no Domain and the Path /"},
		{login, "__Host-y=1; Secure; Path=/account", "a __Host- cookie must be Secure, come over https://, and have no Domain and the Path /"},
		{login, "__Secure-z=1", "a __Secure- cookie must be Secure and come over https://"},
		{login, "no equals sign", "it can't be read as a cookie"},
		{mustURL(t, "https://elsewhere.example/"), "x=fake-x-0123456789", "it came from elsewhere.example, which is not one of the credential's hosts"},
	} {
		changed, _, notes := set(tc.u, tc.line)
		if changed || len(notes) != 1 || notes[0].why != tc.why {
			t.Errorf("%s: %v %+v", tc.line[:min(len(tc.line), 40)], changed, notes)
		}
	}
	if hdr(j, home, at) != before {
		t.Fatal("a refused cookie changed the jar")
	}
	// Accepted: a Secure __Host- cookie over https, a __Secure- one.
	if changed, _, notes := set(login, "__Host-ok=1; Secure; Path=/", "__Secure-ok=1; Secure; Domain=example.com"); !changed || notes != nil {
		t.Fatalf("prefixed cookies that keep their rules: %v %+v", changed, notes)
	}
}

func cookieRelay(t *testing.T, dir string, allow []string, secrets ...Secret) (*Relay, *logBuf) {
	t.Helper()
	r, lb := httpRelay(t, dir, allow, secrets...)
	return r, lb
}

// A site that keeps a session in cookies: it echoes the Cookie header it got, and /login rotates the session.
func cookieSite(t *testing.T) (*httptest.Server, *atomic.Value) {
	var got atomic.Value
	got.Store("")
	mux := http.NewServeMux()
	mux.HandleFunc("/echo", func(w http.ResponseWriter, req *http.Request) {
		c := strings.Join(req.Header.Values("Cookie"), " | ")
		got.Store(c)
		w.Header().Set("X-Echo", c)
		_, _ = io.WriteString(w, "you sent: "+c)
	})
	var n atomic.Int32
	mux.HandleFunc("/login", func(w http.ResponseWriter, req *http.Request) {
		got.Store(strings.Join(req.Header.Values("Cookie"), " | "))
		v := fmt.Sprintf("fake-rotated-%04d-0123", n.Add(1))
		if q := req.URL.Query().Get("value"); q != "" {
			v = q
		}
		w.Header().Add("Set-Cookie", "sid="+v+"; Path=/; HttpOnly")
		w.Header().Add("Set-Cookie", "seen=1; Path=/")
		w.Header().Add("Set-Cookie", "far=fake-far-0123456789; Domain=other.example")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"session":%q}`, v)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &got
}

func TestACookiesCredentialFillsTheCookieHeader_andKeepsWhatTheSiteSets(t *testing.T) {
	srv, got := cookieSite(t)
	_, port, o := serverAt(t, srv)
	here := "127.0.0.1:" + itoa(port)
	r, logs := cookieRelay(t, "", []string{here},
		Secret{Name: "SITE", Type: "cookies", Value: "sid=" + fakeSid + "; theme=dark", Hosts: []string{"http://" + here}},
		Secret{Name: "SECURE", Type: "cookies", Value: "127.0.0.1\tFALSE\t/\tTRUE\t0\tsid\tfake-secure-0123456789",
			Hosts: []string{"http://" + here}})
	call := func(path string, headers ...[2]string) (protocol.HTTPAnswer, string) {
		t.Helper()
		_, a, body := do(t, r, o, protocol.HTTPCall{Method: "GET", URL: srv.URL + path, Headers: headers, TimeoutMs: 5000}, "")
		if a.Code != "" {
			t.Fatalf("%s: %+v", path, a)
		}
		return a, body
	}

	// Filled beside the cookies the call names itself; the answer scrubbed of the long values (theme=dark is too short).
	a, body := call("/echo", [2]string{"Cookie", "lang=en; {{bridge.SITE}}"})
	if got.Load() != "lang=en; sid="+fakeSid+"; theme=dark" {
		t.Fatalf("the site got Cookie %q", got.Load())
	}
	if body != "you sent: lang=en; sid=[bridge.SITE]; theme=dark" || header(a, "X-Echo") != "lang=en; sid=[bridge.SITE]; theme=dark" ||
		strings.Join(a.Secrets, ",") != "SITE" {
		t.Fatalf("the answer: %q %+v", body, a)
	}

	// What the site sets is kept, never passed back, and its new value is scrubbed from the answer.
	a, body = call("/login", [2]string{"Cookie", "{{bridge.SITE}}"})
	if header(a, "Set-Cookie") != "" || body != `{"session":"[bridge.SITE]"}` {
		t.Fatalf("a rotated session: %q %+v", body, a.Headers)
	}
	if !strings.Contains(logs.String(), `"msg":"cookie refused","call":"c1","credential":"SITE","cookie":"far","host":"127.0.0.1",`+
		`"why":"its Domain (other.example) is neither 127.0.0.1 nor a domain above it"`) || strings.Contains(logs.String(), "fake-far") {
		t.Fatalf("the refusal's log line: %s", logs.String())
	}
	call("/echo", [2]string{"Cookie", "{{bridge.SITE}}"})
	if got.Load() != "sid=fake-rotated-0001-0123; theme=dark; seen=1" {
		t.Fatalf("the next call carries what was set: %q", got.Load())
	}

	// A call without the credential gets its answer's Set-Cookie as it came (no jar of its is involved).
	a, _ = call("/login?value=fake-anonymous-0123")
	if !strings.Contains(strings.Join(func() []string {
		var v []string
		for _, kv := range a.Headers {
			if kv[0] == "Set-Cookie" {
				v = append(v, kv[1])
			}
		}
		return v
	}(), "|"), "sid=fake-anonymous-0123") {
		t.Fatalf("no cookies credential, Set-Cookie passed on: %+v", a.Headers)
	}

	// Nothing in the jar for the request (Secure cookies, over http): the placeholder goes, and the header if empty.
	call("/echo", [2]string{"Cookie", "lang=en; {{bridge.SECURE}}"})
	if got.Load() != "lang=en" {
		t.Fatalf("nothing matched, beside lang: %q", got.Load())
	}
	call("/echo", [2]string{"Cookie", "{{bridge.SECURE}}"})
	if got.Load() != "" {
		t.Fatalf("nothing matched: the header is not sent: %q", got.Load())
	}
	// Both jars in one header, and the secure-only credential's value still scrubbed from any answer.
	call("/echo", [2]string{"Cookie", "{{bridge.SECURE}}; {{bridge.SITE}}"})
	if got.Load() != "sid=fake-rotated-0001-0123; theme=dark; seen=1" {
		t.Fatalf("two jars: %q", got.Load())
	}

	// Only Cookie carries it.
	_, a, _ = do(t, r, o, protocol.HTTPCall{Method: "GET", URL: srv.URL + "/echo", Headers: [][2]string{{"Authorization", "{{bridge.SITE}}"}}}, "")
	if !a.Refused || a.Code != "secret_header" || a.Error != "SITE is filled in only in Cookie" {
		t.Fatalf("another header: %+v", a)
	}
	// The other rules hold: hosts.
	r2, _ := cookieRelay(t, "", []string{here}, Secret{Name: "SITE", Type: "cookies", Value: "sid=" + fakeSid, Hosts: []string{"app.example.com:443"}})
	_, a, _ = do(t, r2, o, protocol.HTTPCall{Method: "GET", URL: srv.URL + "/echo", Headers: [][2]string{{"Cookie", "{{bridge.SITE}}"}}}, "")
	if !a.Refused || a.Code != "secret_host" || a.Error != "SITE is sent only to app.example.com:443" {
		t.Fatalf("another host: %+v", a)
	}
}

// A jar file keeps the cookies across restarts, until the credential's value changes (its owner signed in again).
func TestTheJarFileIsKeptAcrossRestarts_untilTheValueChanges(t *testing.T) {
	srv, got := cookieSite(t)
	_, port, o := serverAt(t, srv)
	here := "127.0.0.1:" + itoa(port)
	dir := t.TempDir()
	jarPath := filepath.Join(dir, "site.cookies.json")
	site := Secret{Name: "SITE", Type: "cookies", Value: "sid=" + fakeSid, Hosts: []string{"http://" + here}, JarFile: jarPath}
	echo := func(r *Relay) string {
		t.Helper()
		if _, a, _ := do(t, r, o, protocol.HTTPCall{Method: "GET", URL: srv.URL + "/echo", Headers: [][2]string{{"Cookie", "{{bridge.SITE}}"}}}, ""); a.Code != "" {
			t.Fatalf("%+v", a)
		}
		return got.Load().(string)
	}
	mode := func() os.FileMode {
		st, err := os.Stat(jarPath)
		if err != nil {
			t.Fatal(err)
		}
		return st.Mode().Perm()
	}
	kept := func() jarFile {
		var f jarFile
		b, _ := os.ReadFile(jarPath)
		if err := json.Unmarshal(b, &f); err != nil {
			t.Fatalf("the jar file: %v", err)
		}
		return f
	}

	r, logs := cookieRelay(t, dir, nil, site)
	if mode() != 0o600 || kept().Seed != fingerprint(site.Value) || len(kept().Cookies) != 1 {
		t.Fatalf("the jar file at the first start: %v %+v", mode(), kept())
	}
	if !strings.Contains(logs.String(), `"msg":"cookies held","name":"SITE","cookies":1,"from":"value"`) {
		t.Fatalf("the start's log: %s", logs.String())
	}
	do(t, r, o, protocol.HTTPCall{Method: "GET", URL: srv.URL + "/login?value=" + fakeRotated, Headers: [][2]string{{"Cookie", "{{bridge.SITE}}"}}}, "")
	if f := kept(); mode() != 0o600 || len(f.Cookies) != 2 || f.Cookies[0].Value != fakeRotated {
		t.Fatalf("written after a change: %v %+v", mode(), f)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("a temporary file was left: %s", e.Name())
		}
	}

	// Restarted with the same value: the jar file's cookies.
	r2, logs2 := cookieRelay(t, dir, nil, site)
	if echo(r2) != "sid="+fakeRotated+"; seen=1" || !strings.Contains(logs2.String(), `"from":"jar file"`) {
		t.Fatalf("after a restart: %q %s", got.Load(), logs2.String())
	}
	// Restarted with a new value: reseeded from it.
	site.Value = "sid=fake-sid-new-login-0123"
	r3, logs3 := cookieRelay(t, dir, nil, site)
	if echo(r3) != "sid=fake-sid-new-login-0123" || kept().Seed != fingerprint(site.Value) ||
		!strings.Contains(logs3.String(), `"from":"value (changed since the jar file was written)"`) {
		t.Fatalf("a new value: %q %s", got.Load(), logs3.String())
	}
	// A jar file the relay can't read stops it.
	_ = os.WriteFile(jarPath, []byte("{"), 0o600)
	if _, err := New(Config{StateDir: dir, Token: "t", Secrets: []Secret{site}}); err == nil || err.Error() !=
		"credential SITE: its jar file site.cookies.json is not a cookie jar the relay wrote: remove it to start again from the credential's value" {
		t.Fatalf("a broken jar file: %v", err)
	}
	// One that can't be written (its directory is gone) stops it too.
	site.JarFile = filepath.Join(dir, "missing", "site.json")
	if _, err := New(Config{StateDir: dir, Token: "t", Secrets: []Secret{site}}); err == nil ||
		!strings.HasPrefix(err.Error(), "credential SITE: its jar file (BYKE_BRIDGE_SECRET_SITE_JAR_FILE) could not be written: ") {
		t.Fatalf("an unwritable jar file: %v", err)
	}
}

// At most 300 cookies: when a new one would pass that, the expired go, then the least recently used.
func TestTheJarKeepsToItsLimit(t *testing.T) {
	j := jarOf(t, "sid="+fakeSid, "app.example.com")
	u := mustURL(t, "https://app.example.com/")
	var lines []string
	for i := range 299 {
		lines = append(lines, fmt.Sprintf("c%03d=v; Path=/other", i))
	}
	if _, _, notes := j.update(u, lines, cookieClock.Add(time.Second)); notes != nil || j.size() != 300 {
		t.Fatalf("300: %d %+v", j.size(), notes)
	}
	hdr(j, u, cookieClock.Add(2*time.Second)) // sid is used; the others (Path=/other) are not
	_, _, notes := j.update(u, []string{"extra=1"}, cookieClock.Add(3*time.Second))
	if j.size() != 300 || len(notes) != 1 || notes[0].cookie != "c000" ||
		notes[0].why != "the jar holds at most 300 cookies: the least recently used was dropped" {
		t.Fatalf("301: %d %+v", j.size(), notes)
	}
	if got := hdr(j, u, cookieClock.Add(4*time.Second)); got != "sid="+fakeSid+"; extra=1" {
		t.Fatalf("kept: %s", got)
	}
	// An expired one goes before any in use.
	if _, _, notes = j.update(u, []string{"brief=1; Max-Age=1; Path=/other"}, cookieClock.Add(5*time.Second)); len(notes) != 1 ||
		notes[0].cookie != "c001" {
		t.Fatalf("room for brief: %+v", notes)
	}
	_, _, notes = j.update(u, []string{"another=1; Path=/other"}, cookieClock.Add(10*time.Second))
	if got := hdr(j, mustURL(t, "https://app.example.com/other"), cookieClock.Add(10*time.Second)); j.size() != 300 || notes != nil ||
		strings.Contains(got, "brief=") || !strings.Contains(got, "c002=v") || !strings.Contains(got, "another=1") {
		t.Fatalf("brief, expired, makes room: %d %+v %s", j.size(), notes, got)
	}
}

// Scrubbing follows the jar: a value it held before is still scrubbed (the seed's), a value it holds now is.
func TestScrubbingFollowsTheJar(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if v := req.URL.Query().Get("set"); v != "" {
			w.Header().Add("Set-Cookie", "sid="+v+"; Path=/")
		}
		_, _ = io.WriteString(w, "stored: "+req.URL.Query().Get("show"))
	}))
	defer srv.Close()
	_, port, o := serverAt(t, srv)
	here := "127.0.0.1:" + itoa(port)
	r, _ := cookieRelay(t, "", []string{here}, Secret{Name: "SITE", Type: "cookies", Value: "sid=" + fakeSid, Hosts: []string{"http://" + here}},
		Secret{Name: "LLM", Value: fakeLLM, Hosts: []string{"api.llm.example:443"}})
	cookieHeader := [][2]string{{"Cookie", "{{bridge.SITE}}"}}
	do(t, r, o, protocol.HTTPCall{Method: "GET", URL: srv.URL + "/?set=" + fakeRotated, Headers: cookieHeader}, "")
	// Any call, with the credential or without: the seed's value, the jar's value now, and a token's, all scrubbed.
	for _, headers := range [][][2]string{nil, cookieHeader} {
		_, a, body := do(t, r, o, protocol.HTTPCall{Method: "GET", URL: srv.URL + "/?show=" + url.QueryEscape(fakeSid+" "+fakeRotated+" "+fakeLLM),
			Headers: headers}, "")
		if a.Code != "" || body != "stored: [bridge.SITE] [bridge.SITE] [bridge.LLM]" {
			t.Fatalf("%v: %q %+v", headers, body, a)
		}
	}
	// Past 32 forms the scrubber takes one pass; it scrubs as the pass a form does.
	var many []string
	for i := range 40 {
		many = append(many, fmt.Sprintf("c%d=fake-cookie-%02d-0123456789", i, i))
	}
	r2, _ := cookieRelay(t, "", []string{here}, Secret{Name: "SITE", Type: "cookies", Value: strings.Join(many, "; "),
		Hosts: []string{"http://" + here}}, Secret{Name: "LLM", Value: fakeLLM, Hosts: []string{"api.llm.example:443"}})
	if s := r2.secrets["SITE"].jar.scrubbed.Load(); s.replacer == nil || len(s.forms) <= replacerFrom {
		t.Fatalf("forms: %d", len(s.forms))
	}
	_, a, body := do(t, r2, o, protocol.HTTPCall{Method: "GET", URL: srv.URL + "/?show=" +
		url.QueryEscape("a fake-cookie-07-0123456789 b fake-cookie-39-0123456789 "+fakeLLM+" "+url.QueryEscape(fakeLLM))}, "")
	if a.Code != "" || body != "stored: a [bridge.SITE] b [bridge.SITE] [bridge.LLM] [bridge.LLM]" {
		t.Fatalf("one pass: %q", body)
	}
}

// Calls in parallel share a jar: each answer is scrubbed of the value it set even when another call has replaced it
// since, the jar ends with one session cookie, and its file is whole.
func TestCallsInParallelShareTheJar(t *testing.T) {
	srv, _ := cookieSite(t)
	_, port, o := serverAt(t, srv)
	here := "127.0.0.1:" + itoa(port)
	dir := t.TempDir()
	jarPath := filepath.Join(dir, "site.json")
	r, _ := cookieRelay(t, dir, nil, Secret{Name: "SITE", Type: "cookies", Value: "sid=" + fakeSid, Hosts: []string{"http://" + here},
		JarFile: jarPath, RPM: 1000})
	var wg sync.WaitGroup
	errs := make(chan string, 64)
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			path := "/login"
			if i%2 == 1 {
				path = "/echo"
			}
			_, a, body := do(t, r, o, protocol.HTTPCall{Method: "GET", URL: srv.URL + path, Headers: [][2]string{{"Cookie", "{{bridge.SITE}}"}},
				TimeoutMs: 10000}, "")
			if a.Code != "" || header(a, "Set-Cookie") != "" || strings.Contains(body, "fake-rotated") || strings.Contains(body, fakeSid) {
				errs <- fmt.Sprintf("%s: %q %+v", path, body, a)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	var f jarFile
	b, _ := os.ReadFile(jarPath)
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatalf("the jar file: %v", err)
	}
	sids := 0
	for _, c := range f.Cookies {
		if c.Name == "sid" {
			sids++
		}
	}
	h := hdr(r.secrets["SITE"].jar, mustURL(t, srv.URL+"/"), r.now())
	if sids != 1 || len(f.Cookies) != 2 || !strings.Contains(h, "sid=fake-rotated-") {
		t.Fatalf("after 20 rotations in parallel: %+v / %s", f.Cookies, h)
	}
}

// The handshake says a cookies credential's type; a token's says none (as before).
func TestTheRelayTellsBykeACredentialsType(t *testing.T) {
	r, _ := cookieRelay(t, "", nil, Secret{Name: "SITE", Type: "cookies", Value: "sid=" + fakeSid, Hosts: []string{"app.example.com:443"}},
		Secret{Name: "LLM", Value: fakeLLM, Hosts: []string{"api.llm.example:443"}})
	b, _ := json.Marshal(r.Secrets())
	if !strings.Contains(string(b), `{"name":"SITE","type":"cookies","hosts":["app.example.com:443"],"headers":["Cookie"],"rpm":120}`) ||
		!strings.Contains(string(b), `{"name":"LLM","hosts":`) || strings.Contains(string(b), "fake-") {
		t.Fatalf("reported: %s", b)
	}
}

func hdr(j *cookieJar, u *url.URL, at time.Time) string {
	h, _ := j.header(u, at)
	return h
}

// A bare name=value says nothing of where its cookies belong: it is one host's, so _HOSTS must name exactly one.
func TestABareCookieValueIsOneHosts(t *testing.T) {
	env := func(value, hosts string) map[string]string {
		return map[string]string{"BYKE_BRIDGE_SECRETS": "SITE", "BYKE_BRIDGE_SECRET_SITE": value,
			"BYKE_BRIDGE_SECRET_SITE_TYPE": "cookies", "BYKE_BRIDGE_SECRET_SITE_HOSTS": hosts}
	}
	const want = "credential SITE: a value of name=value pairs is cookies of one host, and BYKE_BRIDGE_SECRET_SITE_HOSTS " +
		"names 2: name one host, or give the cookies with their domains (a browser extension's JSON export, a Playwright " +
		"storageState or a cookies.txt)"
	for _, tc := range []struct{ value, hosts string }{
		{"sid=fake-secret-value-0123", "app.example.com:443,api.example.com:443"},
		{"Cookie: sid=fake-secret-value-0123; lang=en", "app.example.com:443,http://app.example.com:8080"},
	} {
		if _, err := SecretsFromEnv(envOf(env(tc.value, tc.hosts)), noFiles); err == nil || err.Error() != want {
			t.Errorf("%s: %v", tc.hosts, err)
		}
	}
	if _, err := SecretsFromEnv(envOf(env("sid=fake-secret-value-0123", "app.example.com:443")), noFiles); err != nil {
		t.Fatalf("one host: %v", err)
	}
	// With their domains, cookies may be for several hosts.
	if _, err := SecretsFromEnv(envOf(env(`[{"name":"sid","value":"fake-secret-value-0123","domain":".example.com"}]`,
		"app.example.com:443,api.example.com:443")), noFiles); err != nil {
		t.Fatalf("an export, two hosts: %v", err)
	}
}

// A public suffix (com, co.uk, myshopify.com) is never a cookie's domain, in the value or in what a site sets, but as
// the host's own (host-only).
func TestAPublicSuffixIsNoCookiesDomain(t *testing.T) {
	for _, tc := range []struct{ value, hosts, want string }{
		{`[{"name":"sid","value":"fake-secret-value-0123","domain":".myshopify.com"}]`, "shop.myshopify.com:443",
			"credential SITE: the cookie sid's domain (myshopify.com) is a public suffix: a cookie for every site under it is refused"},
		{".co.uk\tTRUE\t/\tFALSE\t0\tsid\tfake-secret-value-0123", "www.example.co.uk:443",
			"credential SITE: the cookie sid's domain (co.uk) is a public suffix: a cookie for every site under it is refused"},
		{`{"cookies":[{"name":"sid","value":"fake-secret-value-0123","domain":".com","path":"/","expires":-1}]}`, "app.example.com:443",
			"credential SITE: the cookie sid's domain (com) is a public suffix: a cookie for every site under it is refused"},
	} {
		_, err := SecretsFromEnv(envOf(map[string]string{"BYKE_BRIDGE_SECRETS": "SITE", "BYKE_BRIDGE_SECRET_SITE": tc.value,
			"BYKE_BRIDGE_SECRET_SITE_TYPE": "cookies", "BYKE_BRIDGE_SECRET_SITE_HOSTS": tc.hosts}), noFiles)
		if err == nil || err.Error() != tc.want {
			t.Errorf("%s: %v", tc.hosts, err)
		}
	}
	// A host-only cookie of a host that is a suffix itself, and a domain under a suffix, are fine; another site's
	// cookie is left out whatever its domain.
	j := jarOf(t, `[{"name":"a","value":"1","domain":"myshopify.com","hostOnly":true},
		{"name":"b","value":"2","domain":".example.co.uk"}]`, "myshopify.com", "www.example.co.uk")
	if describe(j.seed) != "a=1 myshopify.com / | b=2 .example.co.uk /" || j.leftOut != 0 {
		t.Fatalf("seed: %s", describe(j.seed))
	}
	_, err := newCookieJar("SITE", "BYKE_BRIDGE_SECRET_SITE", `[{"name":"a","value":"1","domain":".example.com"},
		{"name":"c","value":"3","domain":".co.uk"}]`, "", []string{"app.example.com"}, 1, cookieClock)
	if err != nil {
		t.Fatalf("a suffix cookie for another site is left out: %v", err)
	}

	// What a site sets.
	j = jarOf(t, "shop.myshopify.com\tFALSE\t/\tFALSE\t0\tsid\t"+fakeSid+"\nwww.example.co.uk\tFALSE\t/\tFALSE\t0\tsid\t"+fakeSid+
		"\nlocalhost\tFALSE\t/\tFALSE\t0\tsid\t"+fakeSid, "shop.myshopify.com", "www.example.co.uk", "localhost")
	shop, uk := mustURL(t, "https://shop.myshopify.com/"), mustURL(t, "https://www.example.co.uk/")
	for _, tc := range []struct {
		u          *url.URL
		line, why  string
		hostOnlyAt string
	}{
		{shop, "a=fake-a-0123456789; Domain=myshopify.com", "its Domain (myshopify.com) is a public suffix: a cookie for every site under it is refused", ""},
		{uk, "b=fake-b-0123456789; Domain=.co.uk", "its Domain (co.uk) is a public suffix: a cookie for every site under it is refused", ""},
		{uk, "c=fake-c-0123456789; Domain=uk", "its Domain (uk) is a public suffix: a cookie for every site under it is refused", ""},
		{uk, "d=fake-d-0123456789; Domain=example.co.uk", "", ""},
		{shop, "e=fake-e-0123456789; Domain=shop.myshopify.com", "", ""},
		{mustURL(t, "http://localhost:8080/"), "f=fake-f-0123456789; Domain=localhost", "", "localhost"},
	} {
		_, _, notes := j.update(tc.u, []string{tc.line}, cookieClock)
		switch {
		case tc.why != "" && (len(notes) != 1 || notes[0].why != tc.why):
			t.Errorf("%s: %+v", tc.line, notes)
		case tc.why == "" && notes != nil:
			t.Errorf("%s: refused: %+v", tc.line, notes)
		}
	}
	j.mu.Lock()
	for _, c := range j.cookies {
		if c.Name == "f" && (!c.HostOnly || c.Domain != "localhost") || c.Name == "d" && (c.HostOnly || c.Domain != "example.co.uk") {
			t.Errorf("kept as: %+v", *c)
		}
	}
	j.mu.Unlock()
}

// A jar file is a regular file of its own: never a symbolic link; one others could read is made 0600, and logged.
func TestTheJarFileMustBeTheRelaysOwn(t *testing.T) {
	dir := t.TempDir()
	site := Secret{Name: "SITE", Type: "cookies", Value: "sid=" + fakeSid, Hosts: []string{"app.example.com:443"},
		JarFile: filepath.Join(dir, "site.json")}
	open := func() (*logBuf, error) {
		lb := &logBuf{}
		_, err := New(Config{StateDir: dir, Token: "t", Secrets: []Secret{site}, Log: slog.New(slog.NewJSONHandler(lb, nil))})
		return lb, err
	}
	// A symbolic link, even to a good jar file.
	target := filepath.Join(dir, "elsewhere.json")
	site.JarFile = target
	if _, err := open(); err != nil {
		t.Fatal(err)
	}
	site.JarFile = filepath.Join(dir, "link.json")
	if err := os.Symlink(target, site.JarFile); err != nil {
		t.Skip("no symbolic links here:", err)
	}
	if _, err := open(); err == nil ||
		err.Error() != "credential SITE: its jar file (BYKE_BRIDGE_SECRET_SITE_JAR_FILE) is a symbolic link: name the file itself" {
		t.Fatalf("a symbolic link: %v", err)
	}
	// A directory.
	site.JarFile = filepath.Join(dir, "a-dir")
	_ = os.Mkdir(site.JarFile, 0o700)
	if _, err := open(); err == nil || err.Error() != "credential SITE: its jar file (BYKE_BRIDGE_SECRET_SITE_JAR_FILE) is not a regular file" {
		t.Fatalf("a directory: %v", err)
	}
	// Readable by others: made 0600, and said so.
	site.JarFile = target
	if err := os.Chmod(target, 0o644); err != nil {
		t.Fatal(err)
	}
	logs, err := open()
	st, _ := os.Stat(target)
	if err != nil || st.Mode().Perm() != 0o600 || !strings.Contains(logs.String(), `"level":"WARN","msg":"a cookies credential's jar file `+
		`was open to others","name":"SITE","jar_file":"`+target+`","fixed":"its mode was 0644 (others than its owner could read it): made 0600"`) {
		t.Fatalf("a jar file others could read: %v %v %s", err, st.Mode(), logs.String())
	}
	if logs, _ := open(); strings.Contains(logs.String(), "open to others") {
		t.Fatalf("a 0600 jar file is not reported: %s", logs.String())
	}
}

// A jar's scrubber is rebuilt off the call path: until the rebuild lands, every answer (a call's that neither sent nor
// set the value included) is scrubbed of the values it doesn't cover yet; then it covers them.
func TestAJarsScrubberIsRebuiltOffTheCallPath(t *testing.T) {
	r, _ := cookieRelay(t, "", nil, Secret{Name: "SITE", Type: "cookies", Value: "sid=" + fakeSid, Hosts: []string{"app.example.com:443"}},
		Secret{Name: "LLM", Value: fakeLLM, Hosts: []string{"api.llm.example:443"}})
	j := r.secrets["SITE"].jar
	before := j.scrubbed.Load()

	// A rebuild "on its way" (held): the change publishes nothing new, and the call path doesn't build one.
	j.rebuilding.Store(true)
	r.keepCookies(r.secrets["SITE"], mustURL(t, "https://app.example.com/"), []string{"sid=" + fakeRotated + "; Path=/"}, "c1")
	if j.scrubbed.Load() != before || j.scrubs(fakeRotated) {
		t.Fatal("the call path rebuilt the scrubber")
	}
	stored := "stored: " + fakeRotated + " " + base64.StdEncoding.EncodeToString([]byte(fakeRotated)) + " " + fakeSid + " " + fakeLLM
	want := "stored: [bridge.SITE] [bridge.SITE] [bridge.SITE] [bridge.LLM]"
	if got := string(r.scrub([]byte(stored))); got != want {
		t.Fatalf("before the rebuild lands: %s", got)
	}

	// The rebuild lands: the new value is covered by the scrubber itself.
	j.rebuilding.Store(false)
	j.rebuildLater()
	deadline := time.Now().Add(5 * time.Second)
	for !j.scrubs(fakeRotated) && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if s := j.scrubbed.Load(); !j.scrubs(fakeRotated) || s.version != j.valuesVersion.Load() {
		t.Fatal("the rebuild did not land")
	}
	if got := string(r.scrub([]byte(stored))); got != want {
		t.Fatalf("after the rebuild: %s", got)
	}
	// Each jar scrubs only its own: a token credential's scrubber is not rebuilt with it.
	if r.tokens.covered != nil || len(r.tokens.forms) == 0 {
		t.Fatalf("the tokens' scrubber: %+v", r.tokens)
	}
}
