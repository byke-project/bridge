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
	hp := hostPort(host, port)
	for _, h := range r.secrets {
		if h.hosts[hp] {
			return true
		}
	}
	return false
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

	// The host: each credential's own hosts; with none, the allow list.
	dialTo := res.host
	if len(held) == 0 {
		addr, ok := r.allowed(u.Hostname(), portN)
		if !ok {
			return refuse2("not_allowed", "this relay's allow list does not name "+res.host)
		}
		dialTo = addr
	}
	for _, h := range held {
		if !h.hosts[res.host] {
			return refuse2("secret_host", fmt.Sprintf("%s is sent only to %s", h.Name, strings.Join(h.info().Hosts, ", ")))
		}
	}
	for _, h := range held {
		if len(h.paths) == 0 {
			continue
		}
		if !plainPath(u) {
			return refuse2("secret_path", fmt.Sprintf("%s is bound to paths, and this one has a . or .. segment or an escaped slash", h.Name))
		}
		if !h.pathAllows(res.method, u) {
			return refuse2("secret_path", fmt.Sprintf("%s is sent only with %s, not with %s %s", h.Name,
				strings.Join(h.info().Paths, ", "), res.method, u.Path))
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
	var asked string
	for _, h := range held {
		if len(h.Models) == 0 {
			continue
		}
		model, isJSON, single := bodyModel(body, headerValue(call.Headers, "Content-Type"))
		if !isJSON {
			continue
		}
		if !single || !contains(h.Models, model) {
			giveBack()
			what := fmt.Sprintf("not %q", model)
			if !single {
				what = "and the body names no single model it can read"
			}
			return refuse2("model_not_allowed", fmt.Sprintf("%s may be used only with %s, %s", h.Name, strings.Join(h.Models, ", "), what))
		}
		asked = model
	}
	for _, h := range held {
		if h.TokensPerDay > 0 && r.usage.spent(h.Name, now) >= h.TokensPerDay {
			giveBack()
			return refuse2("token_cap", fmt.Sprintf("%s has used its %d tokens for today: it can be used again after midnight UTC",
				h.Name, h.TokensPerDay))
		}
	}

	// The request, its credentials filled in.
	timeout := time.Duration(call.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	timeout = min(timeout, maxHTTPTimeout)
	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), dialPinKey{},
		dialPin{asked: net.JoinHostPort(u.Hostname(), port), dial: dialTo}), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, res.method, call.URL, bytes.NewReader(body))
	if err != nil {
		giveBack()
		return refuse2("invalid_request", "the request can't be made: "+reason(err))
	}
	for _, kv := range call.Headers {
		req.Header.Add(kv[0], placeholder.ReplaceAllStringFunc(kv[1], func(m string) string {
			return r.secrets[placeholder.FindStringSubmatch(m)[1]].Value
		}))
	}
	if len(held) > 0 {
		// The relay asks for gzip itself and reads it, so the answer it scrubs is the answer as written.
		req.Header.Del("Accept-Encoding")
	}
	transport, err := r.httpTransport(call.CA)
	if err != nil {
		giveBack()
		return refuse2("invalid_request", err.Error())
	}
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse // a redirect is answered as it is, never followed
	}}

	var forms []string
	for _, h := range held {
		forms = append(forms, h.scrub...)
	}
	sort.SliceStable(forms, func(i, j int) bool { return len(forms[i]) > len(forms[j]) })
	names := map[string]string{}
	for _, h := range held {
		for _, f := range h.scrub {
			if _, ok := names[f]; !ok {
				names[f] = h.Name
			}
		}
	}
	scrub := func(b []byte) []byte {
		for _, f := range forms {
			b = bytes.ReplaceAll(b, []byte(f), []byte("[bridge."+names[f]+"]"))
		}
		return b
	}
	fail := func(code, msg string) httpResult {
		msg = string(scrub([]byte(msg)))
		res.answer = protocol.HTTPAnswer{Code: code, Error: msg, Secrets: secrets}
		res.errorMsg = msg
		return res
	}

	resp, err := client.Do(req)
	if err != nil {
		return fail(failCode(ctx, err), "the request to "+res.host+" failed: "+reason(unwrapURL(err)))
	}
	defer resp.Body.Close()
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
	if ce := resp.Header.Get("Content-Encoding"); len(held) > 0 && ce != "" && !strings.EqualFold(ce, "identity") {
		return fail("encoded_answer", fmt.Sprintf("the answer came encoded (%s), so the relay can't check it for credentials: "+
			"it was not passed on", ce))
	}

	// The answer, scrubbed.
	res.body = scrub(got)
	res.answer = protocol.HTTPAnswer{Status: resp.StatusCode, Secrets: secrets}
	keys := make([]string, 0, len(resp.Header))
	for k := range resp.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range resp.Header[k] {
			if k == "Content-Length" && len(res.body) != len(got) {
				v = strconv.Itoa(len(res.body))
			}
			res.answer.Headers = append(res.answer.Headers, [2]string{k, string(scrub([]byte(v)))})
		}
	}

	// An LLM-aware credential: the model and tokens, counted against the day's cap.
	var aware, capped []string
	for _, h := range held {
		if h.llmAware() {
			aware = append(aware, h.Name)
		}
		if h.TokensPerDay > 0 {
			capped = append(capped, h.Name)
		}
	}
	if len(aware) > 0 {
		use := readUsage(got)
		res.answer.Model = use.model
		if res.answer.Model == "" {
			res.answer.Model = asked
		}
		res.answer.PromptTokens, res.answer.CompletionTokens = use.prompt, use.completion
		if err := r.usage.add(capped, use.prompt+use.completion, r.now()); err != nil {
			r.cfg.Log.Warn("the credentials' tokens today were not kept", "error", err.Error())
		}
	}
	return res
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

// bodyModel reads a JSON body's top-level "model": the body is JSON (it parses, or its Content-Type says so), and it
// names exactly one model as a string.
func bodyModel(body []byte, contentType string) (model string, isJSON, single bool) {
	t := bytes.TrimSpace(body)
	saysJSON := strings.Contains(strings.ToLower(contentType), "json")
	if len(t) == 0 || !json.Valid(t) {
		return "", saysJSON && len(t) > 0, false
	}
	dec := json.NewDecoder(bytes.NewReader(t))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return "", true, false
	}
	n := 0
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return "", true, false
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return "", true, false
		}
		if k == "model" {
			n++
			if json.Unmarshal(raw, &model) != nil {
				return "", true, false
			}
		}
	}
	return model, true, n == 1 && model != ""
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

func headerValue(headers [][2]string, name string) string {
	for _, kv := range headers {
		if strings.EqualFold(kv[0], name) {
			return kv[1]
		}
	}
	return ""
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
