package relay

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/publicsuffix"
)

// A cookies credential (since v0.4.0, BYKE_BRIDGE_SECRET_<NAME>_TYPE=cookies) is a cookie jar: {{bridge.NAME}} in a
// Cookie header is filled with the cookies that match the request (RFC 6265: domain, path, secure, expiry), and what
// its hosts set in answers to calls that used it is kept in the jar, never passed back.

// Limits on a cookies credential.
const (
	maxCookies = 300
	// maxCookieSize bounds a cookie's name and value together.
	maxCookieSize = 4096
)

// Credential types.
const (
	typeToken   = "token"
	typeCookies = "cookies"
)

// cookie is one cookie a jar holds, as RFC 6265's storage model keeps it.
type cookie struct {
	Name string `json:"name"`
	// Value is as it is sent (the quotes of a quoted value kept).
	Value string `json:"value"`
	// Domain is lower case, without a leading dot; HostOnly: sent to that host only, not to the names under it.
	Domain   string `json:"domain"`
	HostOnly bool   `json:"host_only,omitempty"`
	Path     string `json:"path"`
	Secure   bool   `json:"secure,omitempty"`
	HTTPOnly bool   `json:"http_only,omitempty"`
	// Expires is when it goes (zero: never by itself: the relay is one long session).
	Expires time.Time `json:"expires,omitzero"`
	Created time.Time `json:"created,omitzero"`
	// Used is when it was last sent or set (the least recently used goes first when the jar is full).
	Used time.Time `json:"used,omitzero"`
}

func (c *cookie) expired(now time.Time) bool { return !c.Expires.IsZero() && !c.Expires.After(now) }

// sentTo says whether c goes with a request to host, at path, over https (secure) or not.
func (c *cookie) sentTo(host, path string, secure bool) bool {
	if c.HostOnly && host != c.Domain || !c.HostOnly && !domainMatch(host, c.Domain) {
		return false
	}
	return pathMatch(path, c.Path) && (!c.Secure || secure)
}

// same: the same cookie, set again as it was (only when it was last used differs).
func (c *cookie) same(o *cookie) bool {
	return c.Name == o.Name && c.Value == o.Value && c.Domain == o.Domain && c.HostOnly == o.HostOnly && c.Path == o.Path &&
		c.Secure == o.Secure && c.HTTPOnly == o.HTTPOnly && c.Expires.Equal(o.Expires)
}

// domainMatch is RFC 6265's: host is domain, or a name under it (never an address).
func domainMatch(host, domain string) bool {
	return host == domain || net.ParseIP(host) == nil && strings.HasSuffix(host, "."+domain)
}

// publicSuffix: a domain under which anyone may have a name (com, co.uk, myshopify.com: the Public Suffix List's,
// private ones included), never a cookie's domain but as its own host's. An address is none.
func publicSuffix(domain string) bool {
	if net.ParseIP(domain) != nil {
		return false
	}
	ps, _ := publicsuffix.PublicSuffix(domain)
	return ps == domain
}

// pathMatch is RFC 6265's: the request's path is the cookie's, or under it.
func pathMatch(reqPath, cookiePath string) bool {
	if reqPath == cookiePath {
		return true
	}
	return strings.HasPrefix(reqPath, cookiePath) &&
		(strings.HasSuffix(cookiePath, "/") || reqPath[len(cookiePath)] == '/')
}

// defaultPath is RFC 6265's default-path: the request's path up to its last /.
func defaultPath(u *url.URL) string {
	p := u.EscapedPath()
	if p == "" || p[0] != '/' {
		return "/"
	}
	if i := strings.LastIndex(p, "/"); i > 0 {
		return p[:i]
	}
	return "/"
}

// requestHost is u's host as cookies name it: lower case, no trailing dot, no port.
func requestHost(u *url.URL) string { return strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")) }

func requestPath(u *url.URL) string {
	if p := u.EscapedPath(); p != "" {
		return p
	}
	return "/"
}

// fingerprint names a credential's value without holding it: a jar file says which value it was seeded from.
func fingerprint(value string) string {
	sum := sha256.Sum256([]byte(value))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ── Reading a cookies credential's value ─────────────────────────────────────────────────────────────────────────

// exportedCookie is a cookie as a browser extension (Cookie-Editor, EditThisCookie, …) or Playwright exports it.
type exportedCookie struct {
	Name           string          `json:"name"`
	Value          string          `json:"value"`
	Domain         string          `json:"domain"`
	HostOnly       *bool           `json:"hostOnly"`
	Path           string          `json:"path"`
	Secure         bool            `json:"secure"`
	HTTPOnly       bool            `json:"httpOnly"`
	Session        bool            `json:"session"`
	ExpirationDate json.RawMessage `json:"expirationDate"`
	Expires        json.RawMessage `json:"expires"`
	Expiry         json.RawMessage `json:"expiry"`
}

// readCookies reads a cookies credential's value: a browser extension's JSON array, a Playwright storageState
// ({"cookies": […]}), a Netscape cookies.txt (#HttpOnly_ lines included), or name=value; … (optionally after
// "Cookie:"), host-only cookies on each of hosts (bare: the last, which says nothing of where its cookies belong).
// Its errors never quote the value.
func readCookies(value string, hosts []string) (list []cookie, bare bool, err error) {
	v := strings.TrimSpace(value)
	switch {
	case v == "":
		return nil, false, errors.New("it is empty")
	case v[0] == '[':
		var raws []json.RawMessage
		if err := json.Unmarshal([]byte(v), &raws); err != nil {
			return nil, false, jsonProblem("a JSON array of cookies", err)
		}
		list, err := decodeExported(raws)
		if err != nil {
			return nil, false, err
		}
		cs, err := fromExported(list)
		return cs, false, err
	case v[0] == '{':
		var state struct {
			Cookies *[]json.RawMessage `json:"cookies"`
		}
		if err := json.Unmarshal([]byte(v), &state); err != nil {
			return nil, false, jsonProblem("a storageState", err)
		}
		if state.Cookies == nil {
			return nil, false, errors.New(`it is a JSON object without "cookies" (a Playwright storageState has them)`)
		}
		list, err := decodeExported(*state.Cookies)
		if err != nil {
			return nil, false, err
		}
		cs, err := fromExported(list)
		return cs, false, err
	case v[0] == '#' || strings.Contains(v, "\t"):
		cs, err := fromNetscape(v)
		return cs, false, err
	default:
		cs, err := fromHeader(v, hosts)
		return cs, true, err
	}
}

// jsonProblem says what is wrong with JSON without quoting it (a syntax error's message quotes a character).
func jsonProblem(what string, err error) error {
	var syntax *json.SyntaxError
	var typ *json.UnmarshalTypeError
	switch {
	case errors.As(err, &syntax):
		return fmt.Errorf("it is not valid JSON (at byte %d)", syntax.Offset)
	case errors.As(err, &typ) && typ.Field == "cookies":
		return errors.New("its cookies is not a list")
	case errors.As(err, &typ):
		return fmt.Errorf("it is JSON, but not %s", what)
	default:
		return fmt.Errorf("it is not %s", what)
	}
}

// decodeExported reads each cookie of an export on its own, so a problem names its cookie by number: the index a
// type error's Field carries differs between Go versions (1.27 writes it, 1.26 does not).
func decodeExported(raws []json.RawMessage) ([]exportedCookie, error) {
	list := make([]exportedCookie, len(raws))
	for i, raw := range raws {
		if err := json.Unmarshal(raw, &list[i]); err != nil {
			var typ *json.UnmarshalTypeError
			if errors.As(err, &typ) && typ.Field != "" {
				return nil, fmt.Errorf("cookie #%d's %s is not a %s", i+1, typ.Field, typ.Type)
			}
			return nil, fmt.Errorf("cookie #%d is not a JSON object", i+1)
		}
	}
	return list, nil
}

func fromExported(list []exportedCookie) ([]cookie, error) {
	out := make([]cookie, 0, len(list))
	for i, e := range list {
		where := fmt.Sprintf("cookie #%d", i+1)
		domain := strings.ToLower(strings.TrimSpace(e.Domain))
		if domain == "" {
			return nil, fmt.Errorf("%s has no domain", where)
		}
		c := cookie{Name: e.Name, Value: e.Value, Domain: strings.TrimPrefix(domain, "."), Path: e.Path, Secure: e.Secure,
			HTTPOnly: e.HTTPOnly}
		// Chrome's API says hostOnly; without it, a leading dot is a domain cookie's (as browsers write them).
		c.HostOnly = !strings.HasPrefix(domain, ".")
		if e.HostOnly != nil {
			c.HostOnly = *e.HostOnly
		}
		if !e.Session {
			for _, raw := range []json.RawMessage{e.ExpirationDate, e.Expires, e.Expiry} {
				t, ok, err := exportedTime(raw)
				if err != nil {
					return nil, fmt.Errorf("%s's expiry is neither seconds since 1970 nor a date", where)
				}
				if ok {
					c.Expires = t
					break
				}
			}
		}
		out = append(out, c)
	}
	return out, nil
}

// exportedTime reads an export's expiry: seconds since 1970 (a number or its text; past 1e11, milliseconds), or a
// date. ok false: none (absent, null, 0 or negative: a session cookie).
func exportedTime(raw json.RawMessage) (time.Time, bool, error) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return time.Time{}, false, nil
	}
	if s[0] == '"' {
		if err := json.Unmarshal(raw, &s); err != nil {
			return time.Time{}, false, err
		}
		if s = strings.TrimSpace(s); s == "" {
			return time.Time{}, false, nil
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC1123, time.RFC1123Z, time.RFC850, time.ANSIC} {
			if t, err := time.Parse(layout, s); err == nil {
				return t.UTC(), true, nil
			}
		}
	}
	n, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(n) || math.IsInf(n, 0) {
		return time.Time{}, false, errors.New("not a time")
	}
	if n <= 0 {
		return time.Time{}, false, nil
	}
	if n > 1e11 {
		n /= 1000
	}
	n = min(n, 253402300799) // 9999-12-31
	sec, frac := math.Modf(n)
	return time.Unix(int64(sec), int64(frac*1e9)).UTC(), true, nil
}

// fromNetscape reads a cookies.txt: domain, include subdomains, path, secure, expiry, name, value, tab separated; a
// line starting #HttpOnly_ is an HttpOnly cookie, any other # line a comment.
func fromNetscape(v string) ([]cookie, error) {
	var out []cookie
	for i, line := range strings.Split(v, "\n") {
		line = strings.TrimRight(line, "\r")
		httpOnly := false
		if rest, ok := strings.CutPrefix(line, "#HttpOnly_"); ok {
			line, httpOnly = rest, true
		} else if strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) == 6 { // an empty value, its tab trimmed
			f = append(f, "")
		}
		if len(f) != 7 {
			return nil, fmt.Errorf("line %d of the cookies.txt has %d tab-separated fields, not 7", i+1, len(f))
		}
		sub, secure := strings.ToUpper(f[1]), strings.ToUpper(f[3])
		if sub != "TRUE" && sub != "FALSE" || secure != "TRUE" && secure != "FALSE" {
			return nil, fmt.Errorf("line %d of the cookies.txt: its 2nd and 4th fields are TRUE or FALSE", i+1)
		}
		exp, err := strconv.ParseInt(strings.TrimSpace(f[4]), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("line %d of the cookies.txt: its 5th field (the expiry) is not seconds since 1970", i+1)
		}
		domain := strings.ToLower(strings.TrimSpace(f[0]))
		c := cookie{Domain: strings.TrimPrefix(domain, "."), HostOnly: sub == "FALSE", Path: f[2], Secure: secure == "TRUE",
			HTTPOnly: httpOnly, Name: f[5], Value: f[6]}
		if exp > 0 {
			c.Expires = time.Unix(min(exp, 253402300799), 0).UTC()
		}
		out = append(out, c)
	}
	return out, nil
}

// fromHeader reads name=value; … (a Cookie header's value, "Cookie:" before it or not) as host-only cookies on
// each of hosts.
func fromHeader(v string, hosts []string) ([]cookie, error) {
	if len(v) >= 7 && strings.EqualFold(v[:7], "cookie:") {
		v = v[7:]
	}
	var out []cookie
	for i, part := range strings.Split(v, ";") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		name, value, ok := strings.Cut(part, "=")
		if !ok {
			return nil, fmt.Errorf("its part %d is not name=value", i+1)
		}
		for _, h := range hosts {
			out = append(out, cookie{Name: strings.TrimSpace(name), Value: strings.TrimSpace(value), Domain: h, HostOnly: true, Path: "/"})
		}
	}
	return out, nil
}

// cookieProblem says what makes c a cookie the relay can't hold (a name that isn't a token, a value it can't send, a
// cookie over 4 KB, a domain that isn't a name); "": none. It names the cookie, never its value.
func cookieProblem(c *cookie) string {
	if !isToken(c.Name) {
		return "a cookie's name is not a token"
	}
	if strings.IndexFunc(c.Value, func(r rune) bool { return r < 0x20 || r == 0x7f || r == ';' }) >= 0 {
		return fmt.Sprintf("the cookie %s's value holds a control character or a ;", c.Name)
	}
	if len(c.Name)+len(c.Value) > maxCookieSize {
		return fmt.Sprintf("the cookie %s is larger than 4 KB (its name and value)", c.Name)
	}
	if c.Domain == "" || strings.ContainsAny(c.Domain, " \t/;,?#@") {
		return fmt.Sprintf("the cookie %s's domain is not a host's name", c.Name)
	}
	if !c.HostOnly && publicSuffix(c.Domain) {
		return fmt.Sprintf("the cookie %s's domain (%s) is a public suffix: a cookie for every site under it is refused",
			c.Name, c.Domain)
	}
	return ""
}

// ── The jar ──────────────────────────────────────────────────────────────────────────────────────────────────────

// cookieJar is a cookies credential's cookies: the ones its value seeds, kept up to date by what its hosts set.
// Calls in parallel share it under its lock.
type cookieJar struct {
	name string
	env  string // BYKE_BRIDGE_SECRET_<NAME>, for errors
	// hosts are the credential's host names (lower case, no port): no cookie is held for any other.
	hosts []string
	file  string // its jar file ("": none, the jar lives in memory)
	seed  []cookie
	// seedPrint is the fingerprint of the value it was seeded from; leftOut, how many of the value's cookies were
	// for other hosts.
	seedPrint string
	leftOut   int

	mu      sync.Mutex
	cookies []*cookie
	version uint64
	// retired are the values it let go since the relay started (replaced, deleted, dropped), the last maxCookies.
	retired []string
	// values are those to scrub: every value it holds now, let go since the start, or its credential's value held;
	// valuesVersion counts their changes (set under mu, read without it).
	values        []string
	valuesVersion atomic.Uint64

	// scrubbed scrubs answers of its values as they were at its version; a rebuild, off the call path, follows a
	// change. formCache keeps each value's forms while it is one (under rebuildMu).
	scrubbed   atomic.Pointer[scrubber]
	rebuilding atomic.Bool
	rebuildMu  sync.Mutex
	formCache  map[string][]string

	saveMu sync.Mutex
	saved  uint64
}

// newCookieJar reads value into a jar for hosts, the host names of its credential's entries _HOSTS entries (none
// held yet: open fills it). Its errors never quote the value.
func newCookieJar(name, env, value, file string, hosts []string, entries int, now time.Time) (*cookieJar, error) {
	j := &cookieJar{name: name, env: env, hosts: hosts, file: file, seedPrint: fingerprint(value)}
	read, bare, err := readCookies(value, hosts)
	if err != nil {
		return nil, fmt.Errorf("credential %s: its value is not cookies the relay can read (a browser extension's JSON "+
			"export, a Playwright storageState, a cookies.txt, or name=value; …): %v", name, err)
	}
	if bare && entries != 1 {
		// One site's cookies would go to every host it names.
		return nil, fmt.Errorf("credential %s: a value of name=value pairs is cookies of one host, and %s_HOSTS names %d: "+
			"name one host, or give the cookies with their domains (a browser extension's JSON export, a Playwright "+
			"storageState or a cookies.txt)", name, env, entries)
	}
	j.seed, j.leftOut, err = j.admit(read, now)
	if err != nil {
		return nil, fmt.Errorf("credential %s: %v", name, err)
	}
	if len(j.seed) == 0 {
		return nil, fmt.Errorf("credential %s: none of its %d cookies is for its hosts (%s), or each has expired", name,
			len(read), strings.Join(hosts, ", "))
	}
	return j, nil
}

// admit checks cookies and keeps those for the jar's hosts that haven't expired; it says how many were for other
// hosts.
func (j *cookieJar) admit(list []cookie, now time.Time) ([]cookie, int, error) {
	var kept []cookie
	leftOut := 0
	for i := range list {
		c := list[i]
		if c.Path == "" || c.Path[0] != '/' {
			c.Path = "/"
		}
		// Another site's cookie is left out whatever it is; one for these hosts must be one the relay can hold.
		if !j.covers(&c) {
			leftOut++
			continue
		}
		if p := cookieProblem(&c); p != "" {
			return nil, 0, errors.New(p)
		}
		if c.expired(now) {
			continue
		}
		if c.Created.IsZero() {
			c.Created = now
		}
		kept = append(kept, c)
	}
	if len(kept) > maxCookies {
		return nil, 0, fmt.Errorf("it holds %d cookies for its hosts, at most %d", len(kept), maxCookies)
	}
	return kept, leftOut, nil
}

// covers: c is sent to one of the jar's hosts at least.
func (j *cookieJar) covers(c *cookie) bool {
	for _, h := range j.hosts {
		if c.HostOnly && h == c.Domain || !c.HostOnly && domainMatch(h, c.Domain) {
			return true
		}
	}
	return false
}

// jarFile is what a jar file holds: the fingerprint of the value it was seeded from, and the cookies.
type jarFile struct {
	Seed    string   `json:"seed"`
	Cookies []cookie `json:"cookies"`
}

// open fills the jar: from its jar file when it was seeded from the value the credential holds now, else from that
// value (written to the jar file, if any). It says which, and what it did to the jar file's mode, if anything.
func (j *cookieJar) open(now time.Time) (from, fixed string, err error) {
	if j.file == "" {
		j.set(j.seed)
		return "value", "", nil
	}
	b, fixed, err := j.readFile()
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "value", "", j.reseed()
	case err != nil:
		return "", "", err
	}
	from, err = j.load(b, now)
	return from, fixed, err
}

// readFile reads the jar file: a regular file, never a symbolic link (nor one swapped in while it is opened), made
// 0600 when others than its owner could read or write it.
func (j *cookieJar) readFile() ([]byte, string, error) {
	where := fmt.Sprintf("credential %s: its jar file (%s_JAR_FILE)", j.name, j.env)
	before, err := os.Lstat(j.file)
	if errors.Is(err, os.ErrNotExist) {
		return nil, "", err
	}
	if err != nil {
		return nil, "", fmt.Errorf("%s could not be read: %v", where, err)
	}
	if before.Mode()&os.ModeSymlink != 0 {
		return nil, "", fmt.Errorf("%s is a symbolic link: name the file itself", where)
	}
	if !before.Mode().IsRegular() {
		return nil, "", fmt.Errorf("%s is not a regular file", where)
	}
	f, err := os.Open(j.file)
	if err != nil {
		return nil, "", fmt.Errorf("%s could not be read: %v", where, err)
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return nil, "", fmt.Errorf("%s changed while it was opened", where)
	}
	fixed := ""
	if perm := opened.Mode().Perm(); perm&0o077 != 0 {
		if err := f.Chmod(0o600); err != nil {
			return nil, "", fmt.Errorf("%s could be read by others than its owner (mode %04o), and could not be made 0600: %v",
				where, perm, err)
		}
		fixed = fmt.Sprintf("its mode was %04o (others than its owner could read it): made 0600", perm)
	}
	b, err := io.ReadAll(f)
	if err != nil {
		return nil, "", fmt.Errorf("%s could not be read: %v", where, err)
	}
	return b, fixed, nil
}

// load fills the jar from its jar file's bytes, or from its value when that changed since the file was written.
func (j *cookieJar) load(b []byte, now time.Time) (string, error) {
	var f jarFile
	if err := json.Unmarshal(b, &f); err != nil || f.Seed == "" {
		return "", fmt.Errorf("credential %s: its jar file %s is not a cookie jar the relay wrote: remove it to start again "+
			"from the credential's value", j.name, filepath.Base(j.file))
	}
	if f.Seed != j.seedPrint {
		// The credential's value changed (its owner signed in again and gave new cookies): those, not the file's.
		return "value (changed since the jar file was written)", j.reseed()
	}
	kept, _, err := j.admit(f.Cookies, now)
	if err != nil {
		return "", fmt.Errorf("credential %s: its jar file %s: %v", j.name, filepath.Base(j.file), err)
	}
	j.set(kept)
	return "jar file", nil
}

func (j *cookieJar) reseed() error {
	j.set(j.seed)
	if err := j.save(); err != nil {
		return fmt.Errorf("credential %s: its jar file (%s_JAR_FILE) could not be written: %v", j.name, j.env, err)
	}
	return nil
}

func (j *cookieJar) set(list []cookie) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.cookies = make([]*cookie, 0, len(list))
	for i := range list {
		c := list[i]
		j.cookies = append(j.cookies, &c)
	}
	j.version++
	j.refreshValues()
}

// size is how many cookies it holds.
func (j *cookieJar) size() int {
	j.mu.Lock()
	defer j.mu.Unlock()
	return len(j.cookies)
}

// header is the Cookie header's part for a request to u: the cookies that match it (RFC 6265 §5.4), longer paths
// first, then the older first. sent are their values long enough to scrub.
func (j *cookieJar) header(u *url.URL, now time.Time) (header string, sent []string) {
	host, path, secure := requestHost(u), requestPath(u), strings.EqualFold(u.Scheme, "https")
	j.mu.Lock()
	defer j.mu.Unlock()
	var match []*cookie
	for _, c := range j.cookies {
		if !c.expired(now) && c.sentTo(host, path, secure) {
			match = append(match, c)
		}
	}
	sort.SliceStable(match, func(a, b int) bool {
		if len(match[a].Path) != len(match[b].Path) {
			return len(match[a].Path) > len(match[b].Path)
		}
		return match[a].Created.Before(match[b].Created)
	})
	parts := make([]string, len(match))
	for i, c := range match {
		c.Used = now
		parts[i] = c.Name + "=" + c.Value
		if v := unquote(c.Value); len(v) >= minSecretLength {
			sent = append(sent, v)
		}
	}
	return strings.Join(parts, "; "), sent
}

// cookieNote is a cookie an answer set that the jar refused (or one it dropped to make room), for the log.
type cookieNote struct{ cookie, why string }

// update keeps what an answer from u set (its Set-Cookie values), as RFC 6265 §5.3 says, refusing a cookie whose
// domain is not u's host or a domain above it. changed: the jar is not as it was; values: the values to scrub changed.
func (j *cookieJar) update(u *url.URL, lines []string, now time.Time) (changed, values bool, notes []cookieNote) {
	if len(lines) == 0 {
		return false, false, nil
	}
	host, secure := requestHost(u), strings.EqualFold(u.Scheme, "https")
	j.mu.Lock()
	defer j.mu.Unlock()
	before := j.valuesVersion.Load()
	for _, line := range lines {
		c, why := j.fromSetCookie(line, u, host, secure, now)
		if why != "" {
			notes = append(notes, cookieNote{c.Name, why})
			continue
		}
		at := -1
		for i, old := range j.cookies {
			if old.Name == c.Name && old.Domain == c.Domain && old.Path == c.Path {
				at = i
				break
			}
		}
		switch {
		case c.expired(now) && at >= 0: // deleted
			j.retire(j.cookies[at].Value)
			j.cookies = append(j.cookies[:at], j.cookies[at+1:]...)
			changed = true
		case c.expired(now): // deleting one it doesn't hold
		case at >= 0:
			old := j.cookies[at]
			c.Created = old.Created
			changed = changed || !old.same(&c)
			if old.Value != c.Value {
				j.retire(old.Value)
			}
			j.cookies[at] = &c
		default:
			j.cookies = append(j.cookies, &c)
			changed = true
			notes = append(notes, j.makeRoom(&c, now)...)
		}
	}
	if changed {
		j.version++
		j.refreshValues()
	}
	return changed, before != j.valuesVersion.Load(), notes
}

// fromSetCookie reads one Set-Cookie value from u into a cookie, or says why the jar refuses it.
func (j *cookieJar) fromSetCookie(line string, u *url.URL, host string, secure bool, now time.Time) (cookie, string) {
	hc, err := http.ParseSetCookie(line)
	if err != nil {
		name, _, _ := strings.Cut(line, "=")
		if name = strings.TrimSpace(name); !isToken(name) {
			name = "?"
		}
		return cookie{Name: name}, "it can't be read as a cookie"
	}
	c := cookie{Name: hc.Name, Value: hc.Value, Path: hc.Path, Secure: hc.Secure, HTTPOnly: hc.HttpOnly, Created: now, Used: now}
	if hc.Quoted {
		c.Value = `"` + c.Value + `"`
	}
	if len(c.Name)+len(c.Value) > maxCookieSize {
		return c, "it is larger than 4 KB (its name and value)"
	}
	if !j.isHost(host) {
		return c, "it came from " + host + ", which is not one of the credential's hosts"
	}
	if c.Secure && !secure {
		return c, "it is Secure, and came over http://"
	}
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(hc.Domain), "."), "."))
	switch {
	case domain == "":
		c.Domain, c.HostOnly = host, true
	case !domainMatch(host, domain):
		return c, fmt.Sprintf("its Domain (%s) is neither %s nor a domain above it", domain, host)
	case domain == host && (publicSuffix(domain) || net.ParseIP(domain) != nil):
		// RFC 6265 §5.3: a public suffix that is the host itself is a host-only cookie's.
		c.Domain, c.HostOnly = host, true
	case publicSuffix(domain):
		return c, fmt.Sprintf("its Domain (%s) is a public suffix: a cookie for every site under it is refused", domain)
	default:
		c.Domain = domain
	}
	if !j.covers(&c) {
		return c, fmt.Sprintf("its Domain (%s) lies outside the credential's hosts", domain)
	}
	if c.Path == "" || c.Path[0] != '/' {
		c.Path = defaultPath(u)
	}
	if strings.HasPrefix(c.Name, "__Secure-") && (!c.Secure || !secure) {
		return c, "a __Secure- cookie must be Secure and come over https://"
	}
	if strings.HasPrefix(c.Name, "__Host-") && (!c.Secure || !secure || !c.HostOnly || c.Path != "/") {
		return c, "a __Host- cookie must be Secure, come over https://, and have no Domain and the Path /"
	}
	if p := cookieProblem(&c); p != "" {
		return c, p
	}
	// Max-Age before Expires (RFC 6265 §5.3); either in the past deletes it.
	expires := hc.Expires
	if expires.IsZero() && hc.RawExpires != "" {
		if t, err := http.ParseTime(hc.RawExpires); err == nil {
			expires = t
		}
	}
	switch {
	case hc.MaxAge < 0:
		c.Expires = time.Unix(0, 0).UTC()
	case hc.MaxAge > 0:
		c.Expires = now.Add(time.Duration(min(int64(hc.MaxAge), int64(math.MaxInt64/int64(time.Second)))) * time.Second)
	case !expires.IsZero():
		c.Expires = expires.UTC()
		if !c.Expires.After(now) {
			c.Expires = time.Unix(0, 0).UTC()
		}
	}
	return c, ""
}

func (j *cookieJar) isHost(host string) bool {
	for _, h := range j.hosts {
		if h == host {
			return true
		}
	}
	return false
}

// makeRoom keeps the jar within maxCookies after added came in: the expired go first, then the least recently used.
func (j *cookieJar) makeRoom(added *cookie, now time.Time) []cookieNote {
	if len(j.cookies) <= maxCookies {
		return nil
	}
	kept := j.cookies[:0]
	for _, c := range j.cookies {
		if !c.expired(now) {
			kept = append(kept, c)
		}
	}
	j.cookies = kept
	var notes []cookieNote
	for len(j.cookies) > maxCookies {
		oldest := -1
		for i, c := range j.cookies {
			if c != added && (oldest < 0 || lastUse(c).Before(lastUse(j.cookies[oldest]))) {
				oldest = i
			}
		}
		notes = append(notes, cookieNote{j.cookies[oldest].Name, fmt.Sprintf("the jar holds at most %d cookies: the least "+
			"recently used was dropped", maxCookies)})
		j.retire(j.cookies[oldest].Value)
		j.cookies = append(j.cookies[:oldest], j.cookies[oldest+1:]...)
	}
	return notes
}

// retire keeps a value the jar let go, to scrub (a site may still take it, and echo it), the last maxCookies of them.
// The jar's lock is held.
func (j *cookieJar) retire(v string) {
	if v = unquote(v); len(v) < minSecretLength || contains(j.retired, v) {
		return
	}
	j.retired = append(j.retired, v)
	if len(j.retired) > maxCookies {
		j.retired = j.retired[len(j.retired)-maxCookies:]
	}
}

func unquote(v string) string {
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		return v[1 : len(v)-1]
	}
	return v
}

func lastUse(c *cookie) time.Time {
	if c.Used.IsZero() {
		return c.Created
	}
	return c.Used
}

// refreshValues sets the values to scrub: every value the jar holds, let go since the start, or its seed held, long
// enough to scrub (a short value, such as a flag or a language, would mangle answers). The jar's lock is held.
func (j *cookieJar) refreshValues() {
	seen := map[string]bool{}
	var values []string
	add := func(v string) {
		if v = unquote(v); len(v) >= minSecretLength && !seen[v] {
			seen[v] = true
			values = append(values, v)
		}
	}
	for i := range j.seed {
		add(j.seed[i].Value)
	}
	for _, c := range j.cookies {
		add(c.Value)
	}
	for _, v := range j.retired {
		add(v)
	}
	sort.Strings(values)
	if !slices.Equal(values, j.values) {
		j.values = values
		j.valuesVersion.Add(1)
	}
}

// scrubValues are the values to scrub from answers (each in every form scrubForms names), and their version.
func (j *cookieJar) scrubValues() ([]string, uint64) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.values, j.valuesVersion.Load()
}

// rebuild builds the jar's scrubber for its values as they are now, each value's forms made once while it is one.
func (j *cookieJar) rebuild() {
	j.rebuildMu.Lock()
	defer j.rebuildMu.Unlock()
	values, version := j.scrubValues()
	if s := j.scrubbed.Load(); s != nil && s.version >= version {
		return
	}
	cache := make(map[string][]string, len(values))
	covered := make(map[string]bool, len(values))
	var forms []scrubForm
	for _, v := range values {
		fs, ok := j.formCache[v]
		if !ok {
			fs = scrubForms(v)
		}
		cache[v], covered[v] = fs, true
		for _, f := range fs {
			forms = append(forms, scrubForm{f, j.name})
		}
	}
	j.formCache = cache
	s := newScrubber(forms)
	s.covered, s.version = covered, version
	j.scrubbed.Store(s)
}

// rebuildLater rebuilds the jar's scrubber in the background, never on a call's path; changes while it runs are
// folded into one more rebuild.
func (j *cookieJar) rebuildLater() {
	if j.rebuilding.CompareAndSwap(false, true) {
		go j.rebuildLoop()
	}
}

func (j *cookieJar) rebuildLoop() {
	for {
		j.rebuild()
		j.rebuilding.Store(false)
		if j.scrubbed.Load().version >= j.valuesVersion.Load() || !j.rebuilding.CompareAndSwap(false, true) {
			return
		}
	}
}

// scrub scrubs b of the jar's values: by its scrubber, and, while a rebuild is on its way, the values that scrubber
// doesn't cover yet by their forms, made now.
func (j *cookieJar) scrub(b []byte) []byte {
	s := j.scrubbed.Load()
	if s == nil {
		return b
	}
	b = s.apply(b)
	if j.valuesVersion.Load() == s.version {
		return b
	}
	values, _ := j.scrubValues()
	var late []scrubForm
	for _, v := range values {
		if !s.covered[v] {
			for _, f := range scrubForms(v) {
				late = append(late, scrubForm{f, j.name})
			}
		}
	}
	return scrubWith(b, late)
}

// scrubs says whether the jar's scrubber scrubs v now.
func (j *cookieJar) scrubs(v string) bool {
	s := j.scrubbed.Load()
	return s != nil && s.covered[v]
}

// save writes the jar to its jar file, if it has one and changed since: whole, to a file of mode 0600 renamed into
// place. Saves run one at a time, each writing the jar as it is then.
func (j *cookieJar) save() error {
	if j.file == "" {
		return nil
	}
	j.saveMu.Lock()
	defer j.saveMu.Unlock()
	j.mu.Lock()
	version := j.version
	f := jarFile{Seed: j.seedPrint, Cookies: make([]cookie, len(j.cookies))}
	for i, c := range j.cookies {
		f.Cookies[i] = *c
	}
	j.mu.Unlock()
	if version <= j.saved {
		return nil
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(j.file), "."+filepath.Base(j.file)+".*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), j.file); err != nil {
		return err
	}
	j.saved = version
	return nil
}

// fillCookies tidies a Cookie header a jar filled: its parts trimmed, the empty ones (a jar with nothing for the
// request) dropped. ok false: nothing is left, and the header is not sent.
func fillCookies(v string) (string, bool) {
	var parts []string
	for _, p := range strings.Split(v, ";") {
		if p = strings.TrimSpace(p); p != "" {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, "; "), len(parts) > 0
}

// setCookieValues are the values Set-Cookie lines carry that are long enough to scrub (unquoted), whether the jar
// took them or not.
func setCookieValues(lines []string) []string {
	var out []string
	for _, line := range lines {
		first, _, _ := strings.Cut(line, ";")
		_, v, ok := strings.Cut(first, "=")
		v = unquote(strings.TrimSpace(v))
		if ok && len(v) >= minSecretLength && !contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

// cookieHeaderNames are the answer headers a call using a cookies credential never passes back.
var cookieHeaderNames = []string{"Set-Cookie", "Set-Cookie2"}
