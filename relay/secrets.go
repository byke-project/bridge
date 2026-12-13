package relay

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/byke-project/bridge/protocol"
)

// Secret is a credential the relay holds (since v0.3.0). An http call names it {{bridge.NAME}} in a header value, and
// the relay fills it in itself, only on a request its bindings allow: byke never holds its value.
type Secret struct {
	Name  string
	Value string
	// Hosts are the only host:port it is ever sent to (required).
	Hosts []string
	// Paths, when set, are the only "METHOD /path" it is sent with; a path ending in * matches any path it starts.
	Paths []string
	// RPM is its requests per minute (0: 120).
	RPM int
	// Models, when set, are the only models a JSON body may name.
	Models []string
	// TokensPerDay, when set, caps the tokens its answers' usage may total in a UTC day.
	TokensPerDay int64
}

const (
	defaultRPM = 120
	// minSecretLength keeps a value long enough to be scrubbed from answers without mangling them.
	minSecretLength = 8
)

var (
	secretName  = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
	placeholder = regexp.MustCompile(protocol.PlaceholderPattern)
	// secretSuffixes are the settings a credential's name is followed by in the environment.
	secretSuffixes = []string{"_FILE", "_HOSTS", "_PATHS", "_RPM", "_MODELS", "_TOKENS_PER_DAY"}
)

// SecretsFromEnv reads the credentials BYKE_BRIDGE_SECRETS names: for each NAME, BYKE_BRIDGE_SECRET_<NAME> (or _FILE,
// one trailing newline trimmed), _HOSTS (required), and the optional _PATHS, _RPM, _MODELS and _TOKENS_PER_DAY.
// Its errors name settings, never values.
func SecretsFromEnv(getenv func(string) string, readFile func(string) ([]byte, error)) ([]Secret, error) {
	var out []Secret
	for _, name := range splitList(getenv("BYKE_BRIDGE_SECRETS")) {
		if !secretName.MatchString(name) {
			return nil, fmt.Errorf("BYKE_BRIDGE_SECRETS: %q is not a credential's name (letters, digits and _ only)", name)
		}
		p := "BYKE_BRIDGE_SECRET_" + name
		s := Secret{Name: name}
		value, file := getenv(p), strings.TrimSpace(getenv(p+"_FILE"))
		switch {
		case value != "" && file != "":
			return nil, fmt.Errorf("credential %s: set %s or %s_FILE, not both", name, p, p)
		case file != "":
			b, err := readFile(file)
			if err != nil {
				return nil, fmt.Errorf("credential %s: %s_FILE could not be read: %v", name, p, err)
			}
			v := strings.TrimSuffix(string(b), "\n")
			s.Value = strings.TrimSuffix(v, "\r")
		case value != "":
			s.Value = value
		default:
			return nil, fmt.Errorf("credential %s has no value: set %s, or %s_FILE to a file holding it", name, p, p)
		}
		s.Hosts = splitList(getenv(p + "_HOSTS"))
		s.Paths = splitList(getenv(p + "_PATHS"))
		s.Models = splitList(getenv(p + "_MODELS"))
		if v := strings.TrimSpace(getenv(p + "_RPM")); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 {
				return nil, fmt.Errorf("credential %s: %s_RPM is a whole number of requests a minute, at least 1", name, p)
			}
			s.RPM = n
		}
		if v := strings.TrimSpace(getenv(p + "_TOKENS_PER_DAY")); v != "" {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 1 {
				return nil, fmt.Errorf("credential %s: %s_TOKENS_PER_DAY is a whole number of tokens, at least 1", name, p)
			}
			s.TokensPerDay = n
		}
		out = append(out, s)
	}
	if _, _, err := compileSecrets(out); err != nil {
		return nil, err
	}
	return out, nil
}

// heldSecret is a credential as the relay checks it.
type heldSecret struct {
	Secret
	hosts  map[string]bool // host:port, the host in lower case
	paths  []pathRule
	bucket *bucket
	// scrub are the forms an answer may carry it in, each replaced by [bridge.NAME].
	scrub []string
}

type pathRule struct {
	method, path string
	prefix       bool
}

// llmAware: a credential with a models list or a daily token cap; its answers' model and usage are read.
func (h *heldSecret) llmAware() bool { return len(h.Models) > 0 || h.TokensPerDay > 0 }

func (h *heldSecret) info() protocol.SecretInfo {
	hosts := make([]string, 0, len(h.hosts))
	for k := range h.hosts {
		hosts = append(hosts, k)
	}
	sort.Strings(hosts)
	var paths []string
	for _, p := range h.paths {
		s := p.method + " " + p.path
		if p.prefix {
			s += "*"
		}
		paths = append(paths, s)
	}
	return protocol.SecretInfo{Name: h.Name, Hosts: hosts, Paths: paths, RPM: h.RPM, Models: h.Models, TokensPerDay: h.TokensPerDay}
}

// compileSecrets checks a relay's credentials and readies them; its errors name settings, never values.
func compileSecrets(list []Secret) (map[string]*heldSecret, []protocol.SecretInfo, error) {
	named := map[string]bool{}
	for _, s := range list {
		named[s.Name] = true
	}
	for name := range named {
		for _, suffix := range secretSuffixes {
			if named[name+suffix] {
				return nil, nil, fmt.Errorf("credentials %s and %s clash (BYKE_BRIDGE_SECRET_%s%s would set both): rename one",
					name, name+suffix, name, suffix)
			}
		}
	}
	held := map[string]*heldSecret{}
	var infos []protocol.SecretInfo
	for _, s := range list {
		env := "BYKE_BRIDGE_SECRET_" + s.Name
		if !secretName.MatchString(s.Name) {
			return nil, nil, fmt.Errorf("%q is not a credential's name (letters, digits and _ only)", s.Name)
		}
		if held[s.Name] != nil {
			return nil, nil, fmt.Errorf("credential %s is named twice", s.Name)
		}
		if len(s.Value) < minSecretLength {
			return nil, nil, fmt.Errorf("credential %s: its value is shorter than %d characters (the relay scrubs it from answers, "+
				"which a shorter one would mangle)", s.Name, minSecretLength)
		}
		if strings.IndexFunc(s.Value, func(c rune) bool { return c < 0x20 && c != '\t' || c == 0x7f }) >= 0 {
			return nil, nil, fmt.Errorf("credential %s: its value holds a line break or another control character", s.Name)
		}
		h := &heldSecret{Secret: s, hosts: map[string]bool{}}
		if len(s.Hosts) == 0 {
			return nil, nil, fmt.Errorf("credential %s needs its hosts (%s_HOSTS=host:port,…): the only places it is ever sent", s.Name, env)
		}
		for _, hp := range s.Hosts {
			host, port, err := net.SplitHostPort(strings.TrimSpace(hp))
			n, perr := strconv.Atoi(port)
			if err != nil || host == "" || strings.ContainsAny(host, "*/") || perr != nil || n < 1 || n > 65535 {
				return nil, nil, fmt.Errorf("credential %s: its host %q is not host:port (one name or address, and a port 1-65535)", s.Name, hp)
			}
			h.hosts[hostPort(host, n)] = true
		}
		for _, p := range s.Paths {
			f := strings.Fields(p)
			if len(f) != 2 || !isToken(f[0]) || !strings.HasPrefix(f[1], "/") || strings.Contains(strings.TrimSuffix(f[1], "*"), "*") {
				return nil, nil, fmt.Errorf("credential %s: its path %q is not \"METHOD /path\" (a path ending in * matches any it starts)", s.Name, p)
			}
			rl := pathRule{method: strings.ToUpper(f[0]), path: f[1]}
			if strings.HasSuffix(rl.path, "*") {
				rl.path, rl.prefix = strings.TrimSuffix(rl.path, "*"), true
			}
			h.paths = append(h.paths, rl)
		}
		switch {
		case h.RPM == 0:
			h.RPM = defaultRPM
		case h.RPM < 0:
			return nil, nil, fmt.Errorf("credential %s: its requests a minute are at least 1", s.Name)
		}
		if h.TokensPerDay < 0 {
			return nil, nil, fmt.Errorf("credential %s: its tokens a day are at least 1", s.Name)
		}
		h.Models = nil
		for _, m := range s.Models {
			if m = strings.TrimSpace(m); m == "" {
				return nil, nil, fmt.Errorf("credential %s: its models list holds an empty name", s.Name)
			}
			h.Models = append(h.Models, m)
		}
		h.bucket = newBucket(h.RPM)
		h.scrub = scrubForms(s.Value)
		held[s.Name] = h
		infos = append(infos, h.info())
	}
	return held, infos, nil
}

// scrubForms are the forms an answer may carry a value in: as it is, its token when it is "<Scheme> <token>", and
// each of those escaped as JSON and URLs escape them. Longest first.
func scrubForms(value string) []string {
	bases := []string{value}
	if scheme, token, ok := strings.Cut(value, " "); ok && isToken(scheme) && len(token) >= minSecretLength && !strings.Contains(token, " ") {
		bases = append(bases, token)
	}
	seen := map[string]bool{}
	var out []string
	for _, b := range bases {
		j, _ := json.Marshal(b)
		js := string(j[1 : len(j)-1])
		for _, f := range []string{b, js, strings.ReplaceAll(js, "/", `\/`), url.QueryEscape(b), url.PathEscape(b)} {
			if !seen[f] {
				seen[f] = true
				out = append(out, f)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

// pathAllows says whether a credential bound to paths may be sent with method to u.
func (h *heldSecret) pathAllows(method string, u *url.URL) bool {
	if len(h.paths) == 0 {
		return true
	}
	p := u.Path
	if p == "" {
		p = "/"
	}
	for _, rl := range h.paths {
		if rl.method == method && (p == rl.path || rl.prefix && strings.HasPrefix(p, rl.path)) {
			return true
		}
	}
	return false
}

// plainPath: a path with no . or .. segment and no escaped slash, so the server reads it as the relay matched it.
func plainPath(u *url.URL) bool {
	esc := strings.ToLower(u.EscapedPath())
	if strings.Contains(esc, "%2f") || strings.Contains(esc, "%5c") || strings.Contains(u.Path, `\`) {
		return false
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func hostPort(host string, port int) string {
	return net.JoinHostPort(strings.ToLower(strings.TrimSuffix(host, ".")), strconv.Itoa(port))
}

// isToken: an HTTP token (a method, a header's name).
func isToken(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c > 0x7e || c <= 0x20 || strings.ContainsRune(`"(),/:;<=>?@[\]{}`, c) {
			return false
		}
	}
	return true
}

func splitList(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// bucket is a token bucket: a minute's requests at once, then refilled at that rate.
type bucket struct {
	mu     sync.Mutex
	tokens float64
	size   float64
	perSec float64
	last   time.Time
}

func newBucket(rpm int) *bucket {
	return &bucket{tokens: float64(rpm), size: float64(rpm), perSec: float64(rpm) / 60}
}

// take takes one request, or says how long until there is one.
func (b *bucket) take(now time.Time) (bool, time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.last.IsZero() && now.After(b.last) {
		b.tokens = min(b.size, b.tokens+now.Sub(b.last).Seconds()*b.perSec)
	}
	if now.After(b.last) {
		b.last = now
	}
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	return false, time.Duration((1 - b.tokens) / b.perSec * float64(time.Second))
}

// give gives back a request taken for a call another check refused.
func (b *bucket) give() {
	b.mu.Lock()
	b.tokens = min(b.size, b.tokens+1)
	b.mu.Unlock()
}

// usageBook keeps each credential's tokens for the UTC day, in the state directory, so a restart keeps them.
type usageBook struct {
	mu   sync.Mutex
	path string
	day  string
	used map[string]int64
}

type usageFile struct {
	Day    string           `json:"day"`
	Tokens map[string]int64 `json:"tokens"`
}

func openUsage(path string) (*usageBook, error) {
	u := &usageBook{path: path, used: map[string]int64{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return u, nil
	}
	var f usageFile
	if err == nil {
		err = json.Unmarshal(b, &f)
	}
	if err != nil {
		return nil, fmt.Errorf("%s (the credentials' tokens today) could not be read: %v; remove it to count today's tokens from zero",
			filepath.Base(path), err)
	}
	u.day = f.Day
	for k, v := range f.Tokens {
		u.used[k] = v
	}
	return u, nil
}

func utcDay(now time.Time) string { return now.UTC().Format("2006-01-02") }

// spent is name's tokens on now's UTC day.
func (u *usageBook) spent(name string, now time.Time) int64 {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.day != utcDay(now) {
		return 0
	}
	return u.used[name]
}

// add counts n tokens to each name on now's UTC day, and keeps the book (written whole, then renamed into place).
func (u *usageBook) add(names []string, n int64, now time.Time) error {
	if len(names) == 0 || n <= 0 {
		return nil
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if day := utcDay(now); u.day != day {
		u.day, u.used = day, map[string]int64{}
	}
	for _, name := range names {
		u.used[name] += n
	}
	b, _ := json.Marshal(usageFile{Day: u.day, Tokens: u.used})
	tmp := u.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, u.path)
}
