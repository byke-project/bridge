package relay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/byke-project/bridge/protocol"
)

// Limits on an http call.
const (
	defaultHTTPTimeout = 60 * time.Second
	maxHTTPTimeout     = 300 * time.Second
	// httpReadWait bounds reading a call and its body from the stream.
	httpReadWait = 2 * time.Minute
	// maxTransports bounds the transports kept (one per certificate authority).
	maxTransports = 16
)

// httpResult is an http call's outcome: the answer and its body, and what its log line says.
type httpResult struct {
	answer   protocol.HTTPAnswer
	body     []byte
	method   string
	host     string
	path     string
	bytesUp  int
	errorMsg string
}

// httpStream serves an http stream (since v0.3.0): the relay makes one HTTP request itself, filling in the
// credentials its header values name, after checking the request against the target, the allow list and each
// credential's bindings and limits; the answer goes back with every credential it carried scrubbed.
func (r *Relay) httpStream(s net.Conn, o protocol.Open) {
	started := r.now()
	log := r.cfg.Log.With("call", o.Call, "target", o.Target, "kind", "http")
	if !r.mayReach(o.Host, o.Port) {
		_ = protocol.WriteLine(s, protocol.Opened{Code: "not_allowed",
			Error: "neither this relay's allow list nor its credentials name " + o.Address()})
		log.Warn("refused", "address", o.Address(), "outcome", "not_allowed")
		return
	}
	if err := protocol.WriteLine(s, protocol.Opened{OK: true}); err != nil {
		return
	}
	_ = s.SetReadDeadline(time.Now().Add(httpReadWait))
	var call protocol.HTTPCall
	if err := protocol.ReadLine(s, &call); err != nil {
		return
	}
	var res httpResult
	if call.BodyLength < 0 || call.BodyLength > protocol.MaxHTTPBody {
		res.answer = protocol.HTTPAnswer{Refused: true, Code: "too_large",
			Error: fmt.Sprintf("a request's body is at most %d MiB", protocol.MaxHTTPBody>>20)}
		res.method = call.Method
	} else {
		body := make([]byte, call.BodyLength)
		if _, err := io.ReadFull(s, body); err != nil {
			return
		}
		_ = s.SetReadDeadline(time.Time{})
		res = r.httpCall(o, call, body)
	}
	a := res.answer
	a.BodyLength = int64(len(res.body))
	w := bufio.NewWriterSize(s, 64<<10)
	if protocol.WriteLine(w, a) == nil {
		_, _ = w.Write(res.body)
		_ = w.Flush()
	}

	fields := []any{"method", res.method, "host", res.host, "path", res.path, "secrets", a.Secrets, "status", a.Status,
		"bytes_up", res.bytesUp, "bytes_down", len(res.body), "duration_ms", r.now().Sub(started).Milliseconds(),
		"refused", a.Refused}
	if a.Code != "" {
		fields = append(fields, "code", a.Code, "error", res.errorMsg)
	}
	if a.Model != "" || a.PromptTokens != 0 || a.CompletionTokens != 0 {
		fields = append(fields, "model", a.Model, "prompt_tokens", a.PromptTokens, "completion_tokens", a.CompletionTokens)
	}
	if a.Code != "" {
		log.Warn("http", fields...)
	} else {
		log.Info("http", fields...)
	}
}

// mayReach: a target the allow list names, or a host of a credential the relay holds.
func (r *Relay) mayReach(host string, port int) bool {
	if _, ok := r.allowed(host, port); ok {
		return true
	}
	return r.boundSet[hostPort(host, port)]
}

// httpCall checks one call and, if every check passes, makes it.
func (r *Relay) httpCall(o protocol.Open, call protocol.HTTPCall, body []byte) (res httpResult) {
	res.bytesUp = len(body)
	res.method = strings.ToUpper(call.Method)
	refuse := func(code, msg string) httpResult {
		res.answer = protocol.HTTPAnswer{Refused: true, Code: code, Error: msg}
		res.errorMsg = msg
		return res
	}

	// The URL: http(s), at the target byke registered, and with no credential in it.
	u, err := url.Parse(call.URL)
	if err != nil || u.Host == "" {
		return refuse("invalid_request", "the URL can't be read")
	}
	scheme := strings.ToLower(u.Scheme)
	port := u.Port()
	switch {
	case scheme == "https" && port == "":
		port = "443"
	case scheme == "http" && port == "":
		port = "80"
	case scheme != "http" && scheme != "https":
		return refuse("not_allowed", "the relay makes http:// and https:// requests only")
	}
	portN, err := strconv.Atoi(port)
	if err != nil || portN < 1 || portN > 65535 {
		return refuse("invalid_request", "the URL's port is 1-65535")
	}
	res.host = hostPort(u.Hostname(), portN)
	res.path = u.EscapedPath()
	if res.path == "" {
		res.path = "/"
	}
	if target := hostPort(o.Host, o.Port); res.host != target {
		return refuse("not_allowed", fmt.Sprintf("the URL is for %s, not for the target it was sent to (%s)", res.host, target))
	}
	unescaped, _ := url.PathUnescape(call.URL)
	if placeholder.MatchString(call.URL) || placeholder.MatchString(unescaped) {
		return refuse("not_allowed", "a credential is never put in a URL (URLs end up in logs): name it in a header")
	}
	if !isToken(res.method) {
		return refuse("invalid_request", "the method is not an HTTP method")
	}

	// The credentials its header values name, each held by the relay.
	var held []*heldSecret
	type filled struct {
		h      *heldSecret
		header string
	}
	var fills []filled
	for _, kv := range call.Headers {
		if placeholder.MatchString(kv[0]) {
			return refuse("not_allowed", "a credential is filled in a header's value only, never its name")
		}
		if !isToken(kv[0]) || strings.ContainsAny(kv[1], "\r\n\x00") {
			return refuse("invalid_request", fmt.Sprintf("the header %q is not a valid header", kv[0]))
		}
		for _, m := range placeholder.FindAllStringSubmatch(kv[1], -1) {
			h := r.secrets[m[1]]
			if h == nil {
				return refuse("unknown_secret", "this relay holds no credential named "+m[1])
			}
			fills = append(fills, filled{h, kv[0]})
			if !contains(res.answer.Secrets, h.Name) {
				res.answer.Secrets = append(res.answer.Secrets, h.Name)
				held = append(held, h)
			}
		}
	}
	secrets := res.answer.Secrets
	refuse2 := func(code, msg string) httpResult {
		out := refuse(code, msg)
		out.answer.Secrets = secrets
		return out
	}

	// The host: each credential's own (scheme included); with none, the allow list.
	dialTo := res.host
	if len(held) == 0 {
		addr, ok := r.allowed(u.Hostname(), portN)
		if !ok {
			return refuse2("not_allowed", "this relay's allow list does not name "+res.host)
		}
		dialTo = addr
	}
	for _, h := range held {
		if h.hosts[scheme+"://"+res.host] {
			continue
		}
		other := map[string]string{"http": "https", "https": "http"}[scheme]
		if h.hosts[other+"://"+res.host] {
			return refuse2("secret_host", fmt.Sprintf("%s is sent to %s over %s only", h.Name, res.host, other))
		}
		return refuse2("secret_host", fmt.Sprintf("%s is sent only to %s", h.Name, strings.Join(h.Hosts, ", ")))
	}
	for _, f := range fills {
		if !f.h.headers[strings.ToLower(f.header)] {
			return refuse2("secret_header", fmt.Sprintf("%s is filled in only in %s", f.h.Name, strings.Join(f.h.Headers, ", ")))
		}
	}
	for _, h := range held {
		if len(h.paths) == 0 {
			continue
		}
		if !plainPath(u) {
			return refuse2("secret_path", fmt.Sprintf("%s is bound to paths, and this one has a . or .. segment, an escaped "+
				"slash or a ;", h.Name))
		}
		if !h.pathAllows(res.method, u) {
			return refuse2("secret_path", fmt.Sprintf("%s is sent only with %s, not with %s %s", h.Name,
				strings.Join(h.info().Paths, ", "), res.method, u.Path))
		}
	}
	// A call carrying credentials trusts only theirs (one authority for them all), never the one byke sends.
	ca := call.CA
	if len(held) > 0 {
		ca = held[0].CA
		for _, h := range held[1:] {
			if h.CA != ca {
				return refuse2("invalid_request", fmt.Sprintf("%s and %s trust different certificate authorities: send them in "+
					"separate calls", held[0].Name, h.Name))
			}
		}
	}

	// The limits: requests a minute, models, tokens today.
	now := r.now()
	for i, h := range held {
		if ok, wait := h.bucket.take(now); !ok {
			for _, back := range held[:i] {
				back.bucket.give()
			}
			return refuse2("rate_limited", fmt.Sprintf("%s allows %d requests a minute: the next in %.0f s", h.Name, h.RPM,
				max(1, math.Ceil(wait.Seconds()))))
		}
	}
	giveBack := func() {
		for _, h := range held {
			h.bucket.give()
		}
	}
	facts := readBody(body)
	var asked string
	for _, h := range held {
		if len(h.Models) == 0 || len(body) == 0 {
			continue
		}
		var why string
		switch {
		case !facts.strict:
			why = "its calls' bodies must be strict JSON, and this one isn't"
		case !facts.object || len(facts.models) != 1 || !facts.modelExact || facts.models[0] == "":
			why = "and this body names no single model it can read"
		case !contains(h.Models, facts.models[0]):
			why = fmt.Sprintf("not %q", facts.models[0])
		}
		if why != "" {
			giveBack()
			return refuse2("model_not_allowed", fmt.Sprintf("%s may be used only with %s: %s", h.Name, strings.Join(h.Models, ", "), why))
		}
		asked = facts.models[0]
	}
	var capped []*heldSecret
	for _, h := range held {
		if h.TokensPerDay > 0 {
			capped = append(capped, h)
		}
	}
	var reserved int64
	if len(capped) > 0 {
		if facts.stream && !facts.usageAsked {
			giveBack()
			return refuse2("token_cap", fmt.Sprintf("%s has a daily token cap: a streamed call must ask for its usage "+
				"(stream_options.include_usage)", capped[0].Name))
		}
		reserved = facts.maxTokens
		if reserved <= 0 {
			reserved = defaultReservedTokens
		}
		reserved += int64(len(body) / 4)
		if over := r.usage.reserve(capped, reserved, now); over != nil {
			giveBack()
			return refuse2("token_cap", fmt.Sprintf("%s's %d tokens for today (UTC) are used up, or this call (up to %d tokens) "+
				"would go over them", over.Name, over.TokensPerDay, reserved))
		}
	}
	// charged is what a capped credential is charged when the call ends: its reservation, unless the answer says less.
	charged := reserved
	settled := false
	settle := func() {
		if !settled && len(capped) > 0 {
			settled = true
			if err := r.usage.settle(capped, reserved, charged, r.now()); err != nil {
				r.cfg.Log.Warn("the credentials' tokens today were not kept", "error", err.Error())
			}
		}
	}
	defer settle()

	// The request, its credentials filled in.
	timeout := time.Duration(call.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	timeout = min(timeout, maxHTTPTimeout)
	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), dialPinKey{},
		dialPin{asked: net.JoinHostPort(u.Hostname(), port), dial: dialTo}), timeout)
	defer cancel()
	notSent := func(code, msg string) httpResult {
		giveBack()
		charged = 0
		return refuse2(code, msg)
	}
	req, err := http.NewRequestWithContext(ctx, res.method, call.URL, bytes.NewReader(body))
	if err != nil {
		return notSent("invalid_request", "the request can't be made: "+reason(err))
	}
	// callValues: the cookie values this call sends and its answer sets, scrubbed from that answer even if a call in
	// parallel has replaced them in the jar by then.
	var callValues []scrubForm
	for _, kv := range call.Headers {
		v, ok, sent := r.fill(kv[1], u, now)
		callValues = append(callValues, sent...)
		if ok {
			req.Header.Add(kv[0], v)
		}
	}
	// To a credential's host, the answer must come whole and as written, at the path and method checked: the relay
	// asks for gzip itself and reads it, and drops what would ask for a part, or another path or method.
	guarded := len(held) > 0 || r.boundTo(u.Hostname(), portN)
	if guarded {
		for _, h := range guardedHeaders {
			req.Header.Del(h)
		}
	}
	transport, err := r.httpTransport(ca)
	if err != nil {
		return notSent("invalid_request", err.Error())
	}
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse // a redirect is answered as it is, never followed
	}}
	fail := func(code, msg string) httpResult {
		msg = string(r.scrub([]byte(msg)))
		res.answer = protocol.HTTPAnswer{Code: code, Error: msg, Secrets: secrets}
		res.errorMsg = msg
		return res
	}

	resp, err := client.Do(req)
	if err != nil {
		if neverSent(err) {
			charged = 0
		}
		return fail(failCode(ctx, err), "the request to "+res.host+" failed: "+reason(unwrapURL(err)))
	}
	defer resp.Body.Close()
	// What its hosts set goes into the jars of the cookies credentials the call used (before anything is scrubbed, so
	// a value it also echoes is scrubbed too), and never back.
	jarred := false
	for _, h := range held {
		if h.jar != nil {
			jarred = true
			callValues = append(callValues, r.keepCookies(h, u, resp.Header.Values("Set-Cookie"), o.Call)...)
		}
	}
	if resp.ContentLength > r.maxAnswer {
		return fail("too_large", fmt.Sprintf("the answer is larger than %d MiB", r.maxAnswer>>20))
	}
	got, err := io.ReadAll(io.LimitReader(resp.Body, r.maxAnswer+1))
	if err != nil {
		return fail(failCode(ctx, err), "reading the answer from "+res.host+" failed: "+reason(unwrapURL(err)))
	}
	if int64(len(got)) > r.maxAnswer {
		return fail("too_large", fmt.Sprintf("the answer is larger than %d MiB", r.maxAnswer>>20))
	}
	if ce := resp.Header.Get("Content-Encoding"); guarded && ce != "" && !strings.EqualFold(ce, "identity") {
		return fail("encoded_answer", fmt.Sprintf("the answer came encoded (%s), so the relay can't check it for credentials: "+
			"it was not passed on", ce))
	}

	// The answer, every credential the relay holds scrubbed from it.
	callForms := r.uncovered(callValues)
	res.body = scrubWith(r.scrub(got), callForms)
	res.answer = protocol.HTTPAnswer{Status: resp.StatusCode, Secrets: secrets}
	keys := make([]string, 0, len(resp.Header))
	for k := range resp.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if jarred && contains(cookieHeaderNames, k) {
			continue
		}
		for _, v := range resp.Header[k] {
			if k == "Content-Length" && len(res.body) != len(got) {
				v = strconv.Itoa(len(res.body))
			}
			res.answer.Headers = append(res.answer.Headers, [2]string{k, string(scrubWith(r.scrub([]byte(v)), callForms))})
		}
	}

	// An LLM-aware credential: the model and tokens; a capped one is charged what the answer says it used (its
	// reservation when the answer says nothing and the relay couldn't read the call's body).
	aware := false
	for _, h := range held {
		aware = aware || h.llmAware()
	}
	if aware {
		use := readUsage(got)
		res.answer.Model = use.model
		if res.answer.Model == "" {
			res.answer.Model = asked
		}
		res.answer.PromptTokens, res.answer.CompletionTokens = use.prompt, use.completion
		switch {
		case use.prompt+use.completion > 0:
			charged = use.prompt + use.completion
		case facts.strict || len(body) == 0:
			charged = 0
		}
	}
	return res
}

// defaultReservedTokens is what a capped call reserves for its answer when its body declares no maximum.
const defaultReservedTokens = 8192

// guardedHeaders are dropped from a call to a credential's host: the relay's own Accept-Encoding goes instead (so the
// answer is readable to scrub), and nothing may ask for part of an answer or another method or path than checked.
var guardedHeaders = []string{"Accept-Encoding", "Range", "If-Range", "X-HTTP-Method-Override", "X-HTTP-Method",
	"X-Method-Override", "X-Original-URL", "X-Rewrite-URL"}

// fill fills a header value's {{bridge.NAME}}: a token as it is, a cookies credential with its jar's cookies for u (a
// Cookie header then tidied: ok false when nothing is left, and the header is not sent). sent are the cookie values
// it filled in, by credential.
func (r *Relay) fill(v string, u *url.URL, now time.Time) (out string, ok bool, sent []scrubForm) {
	jarred := false
	out = placeholder.ReplaceAllStringFunc(v, func(m string) string {
		h := r.secrets[placeholder.FindStringSubmatch(m)[1]]
		if h.jar == nil {
			return h.Value
		}
		jarred = true
		header, values := h.jar.header(u, now)
		for _, value := range values {
			sent = append(sent, scrubForm{value, h.Name})
		}
		return header
	})
	if !jarred {
		return out, true, nil
	}
	out, ok = fillCookies(out)
	return out, ok, sent
}

// keepCookies keeps what an answer from u set in h's jar, writes the jar file if it changed, and logs each cookie
// refused (its name and why, never a value). It answers every value the answer set (taken or not), by credential:
// that answer is scrubbed of them even if a call in parallel has replaced them in the jar since.
func (r *Relay) keepCookies(h *heldSecret, u *url.URL, lines []string, call string) []scrubForm {
	changed, values, notes := h.jar.update(u, lines, r.now())
	for _, n := range notes {
		r.cfg.Log.Warn("cookie refused", "call", call, "credential", h.Name, "cookie", n.cookie, "host", requestHost(u), "why", n.why)
	}
	if changed {
		if values {
			r.rebuildScrub()
		}
		if err := h.jar.save(); err != nil {
			r.cfg.Log.Warn("a cookies credential's jar file was not written", "credential", h.Name, "error", err.Error())
		}
	}
	var set []scrubForm
	for _, v := range setCookieValues(lines) {
		set = append(set, scrubForm{v, h.Name})
	}
	return set
}

// uncovered are the scrub forms of those of a call's cookie values (form: the value) the scrubber doesn't cover now:
// none, unless a call in parallel changed the jar meanwhile.
func (r *Relay) uncovered(values []scrubForm) []scrubForm {
	s := r.scrubber.Load()
	var out []scrubForm
	for _, v := range values {
		if s != nil && s.covered[v.form] {
			continue
		}
		for _, f := range scrubForms(v.form) {
			out = append(out, scrubForm{f, v.name})
		}
	}
	return out
}

// scrubWith scrubs b of forms too (those of the cookie values a call sent and its answer set), longest first.
func scrubWith(b []byte, forms []scrubForm) []byte {
	if len(forms) == 0 {
		return b
	}
	sort.SliceStable(forms, func(i, j int) bool { return len(forms[i].form) > len(forms[j].form) })
	for _, f := range forms {
		if bytes.Contains(b, []byte(f.form)) {
			b = bytes.ReplaceAll(b, []byte(f.form), []byte("[bridge."+f.name+"]"))
		}
	}
	return b
}

// scrub replaces every credential the relay holds, in every form it may take, with [bridge.NAME]: each form in turn,
// longest first, or (past replacerFrom forms) in one pass that tries the longest first.
func (r *Relay) scrub(b []byte) []byte {
	s := r.scrubber.Load()
	if s == nil {
		return b
	}
	if s.replacer != nil {
		return []byte(s.replacer.Replace(string(b)))
	}
	for _, f := range s.forms {
		if bytes.Contains(b, []byte(f.form)) {
			b = bytes.ReplaceAll(b, []byte(f.form), []byte("[bridge."+f.name+"]"))
		}
	}
	return b
}

type scrubForm struct{ form, name string }

// scrubber is how answers are scrubbed now: every token credential's forms and every jar's values' as they are.
type scrubber struct {
	forms    []scrubForm // longest first
	replacer *strings.Replacer
	// covered are the jars' values it scrubs (in every form).
	covered map[string]bool
}

// replacerFrom is how many forms make one pass cheaper than a pass a form.
const replacerFrom = 32

// rebuildScrub sets the scrubber anew: at the start, and when a jar's values change. Each value's forms are kept
// while it is a value to scrub, so a jar's change costs only its new values' forms and the new scrubber.
func (r *Relay) rebuildScrub() {
	r.scrubMu.Lock()
	defer r.scrubMu.Unlock()
	forms := append([]scrubForm(nil), r.tokenForms...)
	covered := map[string]bool{}
	cache := map[string][]string{}
	for _, h := range r.jars {
		for _, v := range h.jar.scrubValues() {
			covered[v] = true
			fs, ok := cache[v]
			if !ok {
				if fs, ok = r.formCache[v]; !ok {
					fs = scrubForms(v)
				}
				cache[v] = fs
			}
			for _, f := range fs {
				forms = append(forms, scrubForm{f, h.Name})
			}
		}
	}
	r.formCache = cache
	sort.SliceStable(forms, func(i, j int) bool { return len(forms[i].form) > len(forms[j].form) })
	s := &scrubber{forms: forms, covered: covered}
	if len(forms) > replacerFrom {
		pairs := make([]string, 0, 2*len(forms))
		for _, f := range forms {
			pairs = append(pairs, f.form, "[bridge."+f.name+"]")
		}
		s.replacer = strings.NewReplacer(pairs...)
	}
	r.scrubber.Store(s)
}

// boundTo says whether host:port is where a credential is sent: by its name, or by an address its name resolves to.
func (r *Relay) boundTo(host string, port int) bool {
	if r.boundSet[hostPort(host, port)] {
		return true
	}
	var target []net.IP
	looked := false
	for _, b := range r.bound {
		if b.port != port {
			continue
		}
		if !looked {
			target, looked = lookup(host), true
		}
		for _, ip := range lookup(b.host) {
			for _, t := range target {
				if ip.Equal(t) {
					return true
				}
			}
		}
	}
	return false
}

type boundHost struct {
	host string
	port int
}

func lookup(host string) []net.IP {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addrs, _ := net.DefaultResolver.LookupIPAddr(ctx, host)
	out := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.IP)
	}
	return out
}

// neverSent: the request failed before it could reach the server (dialling, or its certificate refused).
func neverSent(err error) bool {
	var op *net.OpError
	if errors.As(err, &op) && (op.Op == "dial" || op.Op == "proxyconnect") {
		return true
	}
	var verify *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var name x509.HostnameError
	var invalid x509.CertificateInvalidError
	return errors.As(err, &verify) || errors.As(err, &unknown) || errors.As(err, &name) || errors.As(err, &invalid)
}

// dialPin is where a call's checks said to dial its host:port (a network rule's address, not the name again).
type dialPin struct{ asked, dial string }

type dialPinKey struct{}

// httpTransport is the transport for calls trusting ca ("": the system's authorities), kept for its connections.
func (r *Relay) httpTransport(ca string) (*http.Transport, error) {
	r.httpMu.Lock()
	defer r.httpMu.Unlock()
	if t := r.transports[ca]; t != nil {
		return t, nil
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if strings.TrimSpace(ca) != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(ca)) {
			return nil, errors.New("the certificate authority is not PEM certificates")
		}
		tlsCfg.RootCAs = pool
	}
	d := &net.Dialer{Timeout: r.cfg.DialTimeout, KeepAlive: 30 * time.Second}
	t := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if p, ok := ctx.Value(dialPinKey{}).(dialPin); ok && strings.EqualFold(addr, p.asked) {
				addr = p.dial
			}
			return d.DialContext(ctx, network, addr)
		},
		TLSClientConfig:     tlsCfg,
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 15 * time.Second,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     90 * time.Second,
	}
	if len(r.transports) >= maxTransports {
		for _, old := range r.transports {
			old.CloseIdleConnections()
		}
		clear(r.transports)
	}
	r.transports[ca] = t
	return t, nil
}

// bodyFacts are what the relay reads in a call's body to check models and the token cap.
type bodyFacts struct {
	// strict: non-empty, UTF-8, no byte order mark, and JSON as the standard says (no NaN, no Infinity).
	strict bool
	object bool
	// models are the values of every top-level key that reads "model" in any case; modelExact, that each is "model".
	models     []string
	modelExact bool
	// stream: a "stream" key whose value isn't false or null; usageAsked: stream_options.include_usage is true.
	stream, usageAsked bool
	// maxTokens is the largest max_tokens, max_completion_tokens or max_output_tokens it declares (0: none).
	maxTokens int64
}

func readBody(body []byte) (f bodyFacts) {
	f.modelExact = true
	if len(body) == 0 || !utf8.Valid(body) || bytes.HasPrefix(body, []byte("\xef\xbb\xbf")) || !json.Valid(body) {
		return f
	}
	f.strict = true
	dec := json.NewDecoder(bytes.NewReader(body))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return f
	}
	f.object = true
	sawFalse := false
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return f
		}
		key, _ := k.(string)
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return f
		}
		v := strings.TrimSpace(string(raw))
		switch {
		case strings.EqualFold(key, "model"):
			var m string
			_ = json.Unmarshal(raw, &m)
			f.models = append(f.models, m)
			f.modelExact = f.modelExact && key == "model"
		case strings.EqualFold(key, "stream"):
			f.stream = f.stream || v != "false" && v != "null"
		case strings.EqualFold(key, "stream_options"):
			var opts map[string]json.RawMessage
			_ = json.Unmarshal(raw, &opts)
			for ok, ov := range opts {
				if strings.EqualFold(ok, "include_usage") {
					if strings.TrimSpace(string(ov)) == "true" {
						f.usageAsked = true
					} else {
						sawFalse = true
					}
				}
			}
		case strings.EqualFold(key, "max_tokens") || strings.EqualFold(key, "max_completion_tokens") ||
			strings.EqualFold(key, "max_output_tokens"):
			if n, err := strconv.ParseFloat(strings.Trim(v, `"`), 64); err == nil && n > 0 {
				f.maxTokens = max(f.maxTokens, int64(math.Min(math.Ceil(n), math.MaxInt64/2)))
			}
		}
	}
	f.usageAsked = f.usageAsked && !sawFalse
	return f
}

type llmUsage struct {
	model              string
	prompt, completion int64
}

type usageFields struct {
	PromptTokens     int64 `json:"prompt_tokens"`
	CompletionTokens int64 `json:"completion_tokens"`
	InputTokens      int64 `json:"input_tokens"`
	OutputTokens     int64 `json:"output_tokens"`
}

type usageJSON struct {
	Model   string          `json:"model"`
	Usage   json.RawMessage `json:"usage"`
	Message json.RawMessage `json:"message"` // Anthropic's stream: message_start's message
}

// readUsage reads an answer's model and usage: a JSON answer's, or the largest a stream of events (data: lines) said.
func readUsage(body []byte) llmUsage {
	var u llmUsage
	t := bytes.TrimSpace(body)
	if len(t) > 0 && t[0] == '{' {
		u.from(t)
		return u
	}
	for _, line := range bytes.Split(body, []byte("\n")) {
		if d, ok := bytes.CutPrefix(bytes.TrimSpace(line), []byte("data:")); ok {
			if d = bytes.TrimSpace(d); len(d) > 0 && d[0] == '{' {
				u.from(d)
			}
		}
	}
	return u
}

func (u *llmUsage) from(b []byte) {
	var j usageJSON
	if json.Unmarshal(b, &j) != nil {
		return
	}
	var m usageJSON
	if len(j.Message) > 0 && j.Message[0] == '{' && json.Unmarshal(j.Message, &m) == nil && u.model == "" {
		u.model = m.Model
	}
	if u.model == "" {
		u.model = j.Model
	}
	for _, raw := range []json.RawMessage{j.Usage, m.Usage} {
		var f usageFields
		if len(raw) > 0 && raw[0] == '{' && json.Unmarshal(raw, &f) == nil {
			u.prompt = max(u.prompt, f.PromptTokens, f.InputTokens)
			u.completion = max(u.completion, f.CompletionTokens, f.OutputTokens)
		}
	}
}

func failCode(ctx context.Context, err error) string {
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil || errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	return "unreachable"
}

// unwrapURL drops the URL an *url.Error names (its query may hold anything).
func unwrapURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err
	}
	return err
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
