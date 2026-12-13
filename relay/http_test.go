package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byke-project/bridge/protocol"
)

// Fake credentials: never real ones.
const (
	fakeERP   = "Bearer fake/erp+0123456789="
	fakeERPTk = "fake/erp+0123456789="
	fakeLLM   = "sk-fake-llm-0123456789"
)

type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func httpRelay(t *testing.T, dir string, allow []string, secrets ...Secret) (*Relay, *logBuf) {
	t.Helper()
	if dir == "" {
		dir = t.TempDir()
	}
	lb := &logBuf{}
	r, err := New(Config{StateDir: dir, Token: "enroll-me", Allow: allow, Secrets: secrets, Log: slog.New(slog.NewJSONHandler(lb, nil))})
	if err != nil {
		t.Fatal(err)
	}
	return r, lb
}

// serverAt is a test server's host and port, and the Open the gateway sends for it.
func serverAt(t *testing.T, srv *httptest.Server) (string, int, protocol.Open) {
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	return u.Hostname(), port, protocol.Open{Kind: protocol.KindHTTP, Target: "api", Host: u.Hostname(), Port: port, Call: "c1"}
}

// do is the gateway's side of one http stream: Open, the call and its body, then the answer and its body.
func do(t *testing.T, r *Relay, o protocol.Open, call protocol.HTTPCall, body string) (protocol.Opened, protocol.HTTPAnswer, string) {
	t.Helper()
	gw, relaySide := net.Pipe()
	done := make(chan struct{})
	go func() { r.serve(relaySide); close(done) }()
	defer func() { gw.Close(); <-done }()
	_ = gw.SetDeadline(time.Now().Add(20 * time.Second))
	if err := protocol.WriteLine(gw, o); err != nil {
		t.Fatal(err)
	}
	var opened protocol.Opened
	if err := protocol.ReadLine(gw, &opened); err != nil {
		t.Fatal(err)
	}
	if !opened.OK {
		return opened, protocol.HTTPAnswer{}, ""
	}
	call.BodyLength = int64(len(body))
	if err := protocol.WriteLine(gw, call); err != nil {
		t.Fatal(err)
	}
	if body != "" { // net.Pipe blocks on an empty write until a read takes it
		if _, err := io.WriteString(gw, body); err != nil {
			t.Fatal(err)
		}
	}
	var a protocol.HTTPAnswer
	if err := protocol.ReadLine(gw, &a); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, a.BodyLength)
	if _, err := io.ReadFull(gw, b); err != nil {
		t.Fatalf("the answer's body: %v", err)
	}
	return opened, a, string(b)
}

func header(a protocol.HTTPAnswer, name string) string {
	for _, kv := range a.Headers {
		if strings.EqualFold(kv[0], name) {
			return kv[1]
		}
	}
	return ""
}

// The credential is filled in a header's value, nowhere else, and every form of it the answer carries is scrubbed.
func TestAnHTTPCallFillsHeadersOnly_andScrubsTheAnswer(t *testing.T) {
	var gotAuth, gotBody, gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		gotAuth, gotBody, gotQuery = req.Header.Get("Authorization"), string(b), req.URL.RawQuery
		auth := req.Header.Get("Authorization")
		tok := strings.TrimPrefix(auth, "Bearer ")
		w.Header().Set("X-Echo", auth)
		// As an echoing endpoint might: as is, the token alone, JSON-escaped with \/, and URL-escaped.
		fmt.Fprintf(w, `{"auth":%q,"token":%q,"php":"%s","link":"/next?t=%s"}`, auth, tok,
			strings.ReplaceAll(auth, "/", `\/`), url.QueryEscape(tok))
	}))
	defer srv.Close()
	_, port, o := serverAt(t, srv)
	r, logs := httpRelay(t, "", nil, Secret{Name: "ERP_TOKEN", Value: fakeERP, Hosts: []string{"http://127.0.0.1:" + itoa(port)}})

	_, a, body := do(t, r, o, protocol.HTTPCall{Method: "post", URL: srv.URL + "/echo?page=2", TimeoutMs: 5000,
		Headers: [][2]string{{"Authorization", "{{ bridge.ERP_TOKEN }}"}, {"Content-Type", "application/json"}}},
		`{"note":"{{bridge.ERP_TOKEN}}"}`)
	if a.Refused || a.Code != "" || a.Status != 200 {
		t.Fatalf("answer: %+v", a)
	}
	if gotAuth != fakeERP {
		t.Fatalf("the server got Authorization %q", gotAuth)
	}
	if gotBody != `{"note":"{{bridge.ERP_TOKEN}}"}` || gotQuery != "page=2" {
		t.Fatalf("the body and URL are sent as they are, never filled: %q %q", gotBody, gotQuery)
	}
	for _, form := range []string{fakeERPTk, strings.ReplaceAll(fakeERPTk, "/", `\/`), url.QueryEscape(fakeERPTk)} {
		if strings.Contains(body, form) || strings.Contains(header(a, "X-Echo"), form) {
			t.Fatalf("the answer carries the credential (%q): %s / %+v", form, body, a.Headers)
		}
	}
	want := `{"auth":"[bridge.ERP_TOKEN]","token":"[bridge.ERP_TOKEN]","php":"[bridge.ERP_TOKEN]","link":"/next?t=[bridge.ERP_TOKEN]"}`
	if body != want || header(a, "X-Echo") != "[bridge.ERP_TOKEN]" {
		t.Fatalf("scrubbed: %s %+v", body, a.Headers)
	}
	if a.BodyLength != int64(len(want)) || header(a, "Content-Length") != itoa(len(want)) {
		t.Fatalf("the scrubbed length: %d, Content-Length %q", a.BodyLength, header(a, "Content-Length"))
	}
	if strings.Join(a.Secrets, ",") != "ERP_TOKEN" {
		t.Fatalf("secrets: %v", a.Secrets)
	}

	// One JSON line: what was called, with which credential's name, never a value or a body.
	line := strings.TrimSpace(logs.String())
	var entry map[string]any
	if err := json.Unmarshal([]byte(line), &entry); err != nil {
		t.Fatalf("the log line: %v: %s", err, line)
	}
	if entry["msg"] != "http" || entry["call"] != "c1" || entry["method"] != "POST" || entry["path"] != "/echo" ||
		entry["host"] != "127.0.0.1:"+itoa(port) || entry["status"] != float64(200) || entry["refused"] != false {
		t.Fatalf("the log line: %s", line)
	}
	for _, leak := range []string{fakeERPTk, "fake", "note", "page=2", "Authorization"} {
		if strings.Contains(line, leak) {
			t.Fatalf("the log line holds %q: %s", leak, line)
		}
	}
}

// Every refusal is decided before a request is sent.
func TestRefusalsComeBeforeAnyRequest(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { hits.Add(1) }))
	defer srv.Close()
	host, port, o := serverAt(t, srv)
	here := "127.0.0.1:" + itoa(port)
	r, _ := httpRelay(t, "", []string{here},
		Secret{Name: "ERP_TOKEN", Value: fakeERP, Hosts: []string{"http://" + here}, Paths: []string{"GET /api/*", "POST /api/orders"}},
		Secret{Name: "ELSEWHERE", Value: "fake-elsewhere-0123", Hosts: []string{"erp.internal:443"}},
		Secret{Name: "HTTPS_ONLY", Value: "fake-https-only-0123", Hosts: []string{here}})
	auth := [][2]string{{"Authorization", "{{bridge.ERP_TOKEN}}"}}
	for _, tc := range []struct {
		name    string
		open    protocol.Open
		call    protocol.HTTPCall
		code    string
		message string
	}{
		{"a credential in the URL", o, protocol.HTTPCall{Method: "GET", URL: srv.URL + "/api/x?key={{bridge.ERP_TOKEN}}"},
			"not_allowed", "never put in a URL"},
		{"an escaped credential in the URL", o, protocol.HTTPCall{Method: "GET", URL: srv.URL + "/api/%7B%7Bbridge.ERP_TOKEN%7D%7D"},
			"not_allowed", "never put in a URL"},
		{"a URL for another host than the target", o, protocol.HTTPCall{Method: "GET", URL: "http://localhost:" + itoa(port) + "/api/x", Headers: auth},
			"not_allowed", "not for the target"},
		{"a URL for another port", o, protocol.HTTPCall{Method: "GET", URL: "http://" + host + "/api/x", Headers: auth},
			"not_allowed", "not for the target"},
		{"another scheme", o, protocol.HTTPCall{Method: "GET", URL: "ftp://" + here + "/x"}, "not_allowed", "http:// and https://"},
		{"an unknown credential", o, protocol.HTTPCall{Method: "GET", URL: srv.URL + "/api/x",
			Headers: [][2]string{{"X-Key", "{{bridge.NOPE}}"}}}, "unknown_secret", "no credential named NOPE"},
		{"a credential for another host", o, protocol.HTTPCall{Method: "GET", URL: srv.URL + "/api/x",
			Headers: [][2]string{{"X-Key", "{{bridge.ELSEWHERE}}"}}}, "secret_host", "ELSEWHERE is sent only to erp.internal:443"},
		{"a method its paths don't name", o, protocol.HTTPCall{Method: "DELETE", URL: srv.URL + "/api/x", Headers: auth},
			"secret_path", "ERP_TOKEN is sent only with GET /api/*, POST /api/orders"},
		{"a path its paths don't name", o, protocol.HTTPCall{Method: "POST", URL: srv.URL + "/api/orders/7", Headers: auth},
			"secret_path", "not with POST /api/orders/7"},
		{"a path that climbs out", o, protocol.HTTPCall{Method: "GET", URL: srv.URL + "/api/../admin", Headers: auth},
			"secret_path", ".. segment"},
		{"an escaped slash", o, protocol.HTTPCall{Method: "GET", URL: srv.URL + "/api/..%2Fadmin", Headers: auth},
			"secret_path", "escaped slash"},
		{"a ; in a segment", o, protocol.HTTPCall{Method: "GET", URL: srv.URL + "/api;x=1/items", Headers: auth},
			"secret_path", "a ;"},
		{"an escaped ;", o, protocol.HTTPCall{Method: "GET", URL: srv.URL + "/api/items%3B/x", Headers: auth},
			"secret_path", "a ;"},
		{"a header it isn't filled into", o, protocol.HTTPCall{Method: "GET", URL: srv.URL + "/api/x",
			Headers: [][2]string{{"X-Debug", "{{bridge.ERP_TOKEN}}"}}}, "secret_header",
			"ERP_TOKEN is filled in only in Authorization, X-API-Key, api-key"},
		{"http to an https binding", o, protocol.HTTPCall{Method: "GET", URL: srv.URL + "/api/x",
			Headers: [][2]string{{"Authorization", "{{bridge.HTTPS_ONLY}}"}}}, "secret_host", "over https only"},
		{"a credential in a header's name", o, protocol.HTTPCall{Method: "GET", URL: srv.URL + "/api/x",
			Headers: [][2]string{{"{{bridge.ERP_TOKEN}}", "x"}}}, "not_allowed", "value only"},
	} {
		_, a, _ := do(t, r, tc.open, tc.call, "")
		if !a.Refused || a.Code != tc.code || !strings.Contains(a.Error, tc.message) {
			t.Errorf("%s: %+v", tc.name, a)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("a refused call reached the server %d times", hits.Load())
	}
	// Allowed by its path binding: sent.
	if _, a, _ := do(t, r, o, protocol.HTTPCall{Method: "GET", URL: srv.URL + "/api/items/3", Headers: auth}, ""); a.Code != "" || a.Status != 200 {
		t.Fatalf("an allowed call: %+v", a)
	}

	// A target neither the allow list nor a credential names: refused at the stream's opening.
	if opened, _, _ := do(t, r, protocol.Open{Kind: protocol.KindHTTP, Host: "10.9.9.9", Port: 80}, protocol.HTTPCall{}, ""); opened.OK ||
		opened.Code != "not_allowed" {
		t.Fatalf("an unnamed target: %+v", opened)
	}
	// A credential's host is reachable only with that credential: without it, the allow list decides.
	r2, _ := httpRelay(t, "", nil, Secret{Name: "ERP_TOKEN", Value: fakeERP, Hosts: []string{"http://" + here}})
	if _, a, _ := do(t, r2, o, protocol.HTTPCall{Method: "GET", URL: srv.URL + "/x"}, ""); !a.Refused || a.Code != "not_allowed" {
		t.Fatalf("no credential, not in the allow list: %+v", a)
	}
	if _, a, _ := do(t, r2, o, protocol.HTTPCall{Method: "GET", URL: srv.URL + "/x", Headers: auth}, ""); a.Code != "" {
		t.Fatalf("with its credential, no allow list line needed: %+v", a)
	}
}

func TestThePerMinuteLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {}))
	defer srv.Close()
	_, port, o := serverAt(t, srv)
	r, _ := httpRelay(t, "", nil, Secret{Name: "ERP_TOKEN", Value: fakeERP, Hosts: []string{"http://127.0.0.1:" + itoa(port)}, RPM: 2})
	clock := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	r.now = func() time.Time { return clock }
	call := protocol.HTTPCall{Method: "GET", URL: srv.URL, Headers: [][2]string{{"Authorization", "{{bridge.ERP_TOKEN}}"}}}
	codes := func(n int) string {
		var out []string
		for range n {
			_, a, _ := do(t, r, o, call, "")
			out = append(out, a.Code+"|"+itoa(a.Status))
		}
		return strings.Join(out, ",")
	}
	if got := codes(3); got != "|200,|200,rate_limited|0" {
		t.Fatalf("a burst of 3 at 2 a minute: %s", got)
	}
	clock = clock.Add(30 * time.Second) // one more request's worth
	if got := codes(2); got != "|200,rate_limited|0" {
		t.Fatalf("30 s later: %s", got)
	}
}

func TestTheModelsList(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { hits.Add(1) }))
	defer srv.Close()
	_, port, o := serverAt(t, srv)
	r, _ := httpRelay(t, "", nil, Secret{Name: "LLM", Value: fakeLLM, Hosts: []string{"http://127.0.0.1:" + itoa(port)}, Models: []string{"small", "large"}})
	key := [][2]string{{"Authorization", "Bearer {{bridge.LLM}}"}}
	try := func(body string, headers ...[2]string) protocol.HTTPAnswer {
		_, a, _ := do(t, r, o, protocol.HTTPCall{Method: "POST", URL: srv.URL + "/v1/chat/completions", Headers: append(headers, key...)}, body)
		return a
	}
	for _, body := range []string{`{"model":"huge"}`, `{"messages":[]}`, `{"model":"small","model":"huge"}`, `{"model":7}`} {
		if a := try(body); a.Code != "model_not_allowed" || !strings.Contains(a.Error, "LLM may be used only with small, large") {
			t.Fatalf("%s: %+v", body, a)
		}
	}
	for _, body := range []string{`{"model": "small",}`, "\xef\xbb\xbf{\"model\":\"small\"}", `{"model":"small","top_p":NaN}`,
		`{"model":"small","t":Infinity}`, `model=small`} {
		if a := try(body, [2]string{"Content-Type", "text/plain"}); a.Code != "model_not_allowed" || !strings.Contains(a.Error, "strict JSON") {
			t.Fatalf("%q, whatever its Content-Type: %+v", body, a)
		}
	}
	for _, body := range []string{`{"model":"small","MODEL":"huge"}`, `{"Model":"small"}`} {
		if a := try(body); a.Code != "model_not_allowed" || !strings.Contains(a.Error, "no single model") {
			t.Fatalf("%s: %+v", body, a)
		}
	}
	if hits.Load() != 0 {
		t.Fatal("a refused model reached the server")
	}
	if a := try(`{"model":"small","messages":[]}`); a.Code != "" || a.Model != "small" {
		t.Fatalf("a listed model: %+v", a)
	}
	if _, a, _ := do(t, r, o, protocol.HTTPCall{Method: "GET", URL: srv.URL + "/v1/models", Headers: key}, ""); a.Code != "" {
		t.Fatalf("no body: %+v", a)
	}
}

func TestTheDailyTokenCapIsKeptAcrossARestart(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"model":"small-2026-12","choices":[],"usage":{"prompt_tokens":60,"completion_tokens":30}}`)
	}))
	defer srv.Close()
	_, port, o := serverAt(t, srv)
	dir := t.TempDir()
	llm := Secret{Name: "LLM", Value: fakeLLM, Hosts: []string{"http://127.0.0.1:" + itoa(port)}, TokensPerDay: 190}
	clock := time.Date(2026, 12, 13, 23, 0, 0, 0, time.UTC)
	r, logs := httpRelay(t, dir, nil, llm)
	r.now = func() time.Time { return clock }
	call := protocol.HTTPCall{Method: "POST", URL: srv.URL + "/v1/chat/completions", Headers: [][2]string{{"Authorization", "Bearer {{bridge.LLM}}"}}}
	ask := `{"model":"small","max_tokens":10}` // reserves 10 + 33/4 = 18
	_, a, _ := do(t, r, o, call, ask)
	if a.Code != "" || a.Model != "small-2026-12" || a.PromptTokens != 60 || a.CompletionTokens != 30 {
		t.Fatalf("the first call: %+v", a)
	}
	if !strings.Contains(logs.String(), `"model":"small-2026-12","prompt_tokens":60,"completion_tokens":30`) {
		t.Fatalf("the log line's model and tokens: %s", logs.String())
	}
	if _, a, _ = do(t, r, o, call, ask); a.Code != "" {
		t.Fatalf("90 used, 18 reserved, of 190: %+v", a)
	}
	if _, a, _ = do(t, r, o, call, ask); a.Code != "token_cap" || !a.Refused || !strings.Contains(a.Error, "would go over") {
		t.Fatalf("180 used, 18 more would go over 190: %+v", a)
	}
	if _, a, _ = do(t, r, o, call, `{"model":"small"}`); a.Code != "token_cap" {
		t.Fatalf("no maximum declared reserves 8192: %+v", a)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "token-usage.json"))
	if string(b) != `{"day":"2026-12-13","tokens":{"LLM":180}}` {
		t.Fatalf("the kept book: %s", b)
	}

	// Restarted on the same state: still capped today; tomorrow (UTC) it may be used again.
	r2, _ := httpRelay(t, dir, nil, llm)
	r2.now = func() time.Time { return clock }
	if _, a, _ = do(t, r2, o, call, ask); a.Code != "token_cap" {
		t.Fatalf("after a restart: %+v", a)
	}
	clock = clock.Add(90 * time.Minute)
	if _, a, _ = do(t, r2, o, call, ask); a.Code != "" {
		t.Fatalf("the next UTC day: %+v", a)
	}
	// A book that can't be read stops the relay rather than counting from zero.
	_ = os.WriteFile(filepath.Join(dir, "token-usage.json"), []byte("{"), 0o600)
	if _, err := New(Config{StateDir: dir, Token: "t", Secrets: []Secret{llm}}); err == nil || !strings.Contains(err.Error(), "token-usage.json") {
		t.Fatalf("a broken book: %v", err)
	}
}

// A capped call reserves its declared maximum before it is sent; calls on their way count against the cap; one that
// fails on the way is charged its reservation; a stream must ask for its usage.
func TestTokenReservations(t *testing.T) {
	release := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/hold", func(w http.ResponseWriter, req *http.Request) {
		<-release
		_, _ = io.WriteString(w, `{"usage":{"input_tokens":100,"output_tokens":50}}`)
	})
	mux.HandleFunc("/slow", func(w http.ResponseWriter, req *http.Request) {
		select {
		case <-req.Context().Done():
		case <-time.After(5 * time.Second):
		}
	})
	mux.HandleFunc("/nousage", func(w http.ResponseWriter, req *http.Request) { _, _ = io.WriteString(w, `{"ok":true}`) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	_, port, o := serverAt(t, srv)
	dir := t.TempDir()
	r, _ := httpRelay(t, dir, nil, Secret{Name: "LLM", Value: fakeLLM, Hosts: []string{"http://127.0.0.1:" + itoa(port)}, TokensPerDay: 10000})
	key := [][2]string{{"x-api-key", "{{bridge.LLM}}"}}
	at := func(path string) protocol.HTTPCall {
		return protocol.HTTPCall{Method: "POST", URL: srv.URL + path, Headers: key, TimeoutMs: 5000}
	}
	spent := func() int64 { return r.usage.spent("LLM", r.now()) }

	if _, a, _ := do(t, r, o, at("/nousage"), `{"stream":true,"max_tokens":5}`); a.Code != "token_cap" ||
		a.Error != "LLM has a daily token cap: a streamed call must ask for its usage (stream_options.include_usage)" {
		t.Fatalf("a stream without its usage: %+v", a)
	}
	if _, a, _ := do(t, r, o, at("/nousage"), `{"stream":true,"stream_options":{"include_usage":true},"max_tokens":5}`); a.Code != "" || spent() != 0 {
		t.Fatalf("a stream asking for its usage, none reported, strict JSON: charged nothing: %+v %d", a, spent())
	}

	first := make(chan protocol.HTTPAnswer)
	go func() { _, a, _ := do(t, r, o, at("/hold"), `{"max_output_tokens":9000}`); first <- a }()
	deadline := time.Now().Add(5 * time.Second)
	for r.usage.reservedFor("LLM") == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if _, a, _ := do(t, r, o, at("/nousage"), `{"max_completion_tokens":2000}`); a.Code != "token_cap" {
		t.Fatalf("9000 reserved on its way, 2000 more would go over 10000: %+v", a)
	}
	close(release)
	if a := <-first; a.Code != "" || spent() != 150 {
		t.Fatalf("settled to the usage it reported: %+v, spent %d", a, spent())
	}
	if _, a, _ := do(t, r, o, protocol.HTTPCall{Method: "POST", URL: srv.URL + "/slow", Headers: key, TimeoutMs: 100}, `{"max_tokens":40}`); a.Code != "timeout" ||
		spent() != 150+40+4 {
		t.Fatalf("a timeout is charged its reservation: %+v, spent %d", a, spent())
	}
	if r.usage.reservedFor("LLM") != 0 {
		t.Fatalf("reservations left: %d", r.usage.reservedFor("LLM"))
	}
}

func TestReadingABody(t *testing.T) {
	for _, tc := range []struct {
		body string
		want bodyFacts
	}{
		{`{"model":"m","stream":false,"max_tokens":"300"}`, bodyFacts{strict: true, object: true, models: []string{"m"}, modelExact: true, maxTokens: 300}},
		{`{"Model":"m","model":"n"}`, bodyFacts{strict: true, object: true, models: []string{"m", "n"}}},
		{`{"stream":1,"stream_options":{"include_usage":true,"INCLUDE_USAGE":false}}`, bodyFacts{strict: true, object: true, modelExact: true, stream: true}},
		{"\xef\xbb\xbf{\"model\":\"m\"}", bodyFacts{modelExact: true}},
		{`{"model":"m","temperature":NaN}`, bodyFacts{modelExact: true}},
		{`[1]`, bodyFacts{strict: true, modelExact: true}},
	} {
		got := readBody([]byte(tc.body))
		if fmt.Sprint(got) != fmt.Sprint(tc.want) {
			t.Errorf("%s: %+v", tc.body, got)
		}
	}
}

func TestUsageAsProvidersSayIt(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       llmUsage
	}{
		{"chat completions", `{"model":"m1","usage":{"prompt_tokens":5,"completion_tokens":7}}`, llmUsage{"m1", 5, 7}},
		{"messages", `{"model":"m2","usage":{"input_tokens":11,"output_tokens":3}}`, llmUsage{"m2", 11, 3}},
		{"a stream of messages", "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"m3\",\"usage\":{\"input_tokens\":20,\"output_tokens\":1}}}\n\n" +
			"event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":42}}\n\n", llmUsage{"m3", 20, 42}},
		{"a stream of chunks", "data: {\"model\":\"m4\",\"choices\":[]}\n\ndata: {\"model\":\"m4\",\"usage\":{\"prompt_tokens\":9,\"completion_tokens\":4}}\n\ndata: [DONE]\n\n",
			llmUsage{"m4", 9, 4}},
		{"not JSON", "<html>", llmUsage{}},
	} {
		if got := readUsage([]byte(tc.body)); got != tc.want {
			t.Errorf("%s: %+v", tc.name, got)
		}
	}
}

func TestARedirectIsAnsweredNotFollowed(t *testing.T) {
	var landed atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/go", func(w http.ResponseWriter, req *http.Request) { http.Redirect(w, req, "/landing", http.StatusFound) })
	mux.HandleFunc("/landing", func(w http.ResponseWriter, req *http.Request) { landed.Add(1) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	_, port, o := serverAt(t, srv)
	r, _ := httpRelay(t, "", nil, Secret{Name: "ERP_TOKEN", Value: fakeERP, Hosts: []string{"http://127.0.0.1:" + itoa(port)}})
	_, a, _ := do(t, r, o, protocol.HTTPCall{Method: "GET", URL: srv.URL + "/go", Headers: [][2]string{{"Authorization", "{{bridge.ERP_TOKEN}}"}}}, "")
	if a.Code != "" || a.Status != http.StatusFound || header(a, "Location") != "/landing" || landed.Load() != 0 {
		t.Fatalf("the redirect: %+v (landed %d)", a, landed.Load())
	}
}

func TestFailuresOnTheWay(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/big", func(w http.ResponseWriter, req *http.Request) { _, _ = w.Write(bytes.Repeat([]byte("x"), 4096)) })
	mux.HandleFunc("/slow", func(w http.ResponseWriter, req *http.Request) {
		select {
		case <-req.Context().Done():
		case <-time.After(5 * time.Second):
		}
	})
	mux.HandleFunc("/br", func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Encoding", "br")
		_, _ = w.Write([]byte{0x1b, 0x02, 0x00})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	_, port, o := serverAt(t, srv)
	here := "127.0.0.1:" + itoa(port)
	r, _ := httpRelay(t, "", []string{"127.0.0.1:*"}, Secret{Name: "ERP_TOKEN", Value: fakeERP, Hosts: []string{"http://" + here}})
	r.maxAnswer = 1024
	auth := [][2]string{{"Authorization", "{{bridge.ERP_TOKEN}}"}}

	if _, a, _ := do(t, r, o, protocol.HTTPCall{Method: "GET", URL: srv.URL + "/big", Headers: auth}, ""); a.Code != "too_large" || a.Refused || a.BodyLength != 0 {
		t.Fatalf("too large: %+v", a)
	}
	if _, a, _ := do(t, r, o, protocol.HTTPCall{Method: "GET", URL: srv.URL + "/slow", TimeoutMs: 200, Headers: auth}, ""); a.Code != "timeout" {
		t.Fatalf("timeout: %+v", a)
	}
	if _, a, _ := do(t, r, o, protocol.HTTPCall{Method: "GET", URL: srv.URL + "/br", Headers: auth}, ""); a.Code != "encoded_answer" {
		t.Fatalf("an encoding it can't read, with a credential: %+v", a)
	}
	if _, a, _ := do(t, r, o, protocol.HTTPCall{Method: "GET", URL: srv.URL + "/br"}, ""); a.Code != "encoded_answer" {
		t.Fatalf("the same from a credential's host, without the credential: %+v", a)
	}
	plain, _ := httpRelay(t, "", []string{here})
	if _, a, body := do(t, plain, o, protocol.HTTPCall{Method: "GET", URL: srv.URL + "/br"}, ""); a.Code != "" || len(body) != 3 {
		t.Fatalf("from a host no credential is bound to, it is passed on: %+v", a)
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := l.Addr().(*net.TCPAddr).Port
	l.Close()
	co := protocol.Open{Kind: protocol.KindHTTP, Host: "127.0.0.1", Port: closed}
	if _, a, _ := do(t, r, co, protocol.HTTPCall{Method: "GET", URL: "http://127.0.0.1:" + itoa(closed) + "/x?secret=1"}, ""); a.Code != "unreachable" ||
		strings.Contains(a.Error, "secret=1") {
		t.Fatalf("unreachable: %+v", a)
	}
}

// A call carrying a credential trusts the credential's own authority (or the system's), never the one byke sends; a
// call without one trusts byke's.
func TestHTTPSTrustsTheCredentialsAuthority(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer srv.Close()
	_, port, o := serverAt(t, srv)
	here := "127.0.0.1:" + itoa(port)
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	r, _ := httpRelay(t, "", []string{here},
		Secret{Name: "OWN_CA", Value: fakeERP, Hosts: []string{here}, CA: ca},
		Secret{Name: "SYSTEM", Value: "fake-system-0123456", Hosts: []string{"https://" + here}})
	with := func(name string) [][2]string { return [][2]string{{"Authorization", "{{bridge." + name + "}}"}} }
	if _, a, body := do(t, r, o, protocol.HTTPCall{Method: "GET", URL: srv.URL, Headers: with("OWN_CA")}, ""); a.Code != "" || body != "ok" {
		t.Fatalf("its own authority: %+v", a)
	}
	if _, a, _ := do(t, r, o, protocol.HTTPCall{Method: "GET", URL: srv.URL, CA: ca, Headers: with("SYSTEM")}, ""); a.Code != "unreachable" ||
		!strings.Contains(a.Error, "unknown authority") {
		t.Fatalf("byke's authority is ignored for a credential: %+v", a)
	}
	if _, a, _ := do(t, r, o, protocol.HTTPCall{Method: "GET", URL: srv.URL, Headers: [][2]string{{"Authorization", "{{bridge.OWN_CA}}"},
		{"X-API-Key", "{{bridge.SYSTEM}}"}}}, ""); a.Code != "invalid_request" {
		t.Fatalf("credentials that trust different authorities: %+v", a)
	}
	if _, a, body := do(t, r, o, protocol.HTTPCall{Method: "GET", URL: srv.URL, CA: ca}, ""); a.Code != "" || body != "ok" {
		t.Fatalf("no credential: byke's authority: %+v", a)
	}
	// A bare host:port is https only.
	if _, a, _ := do(t, r, o, protocol.HTTPCall{Method: "GET", URL: "http://" + here, Headers: with("OWN_CA")}, ""); a.Code != "secret_host" ||
		a.Error != "OWN_CA is sent to "+here+" over https only" {
		t.Fatalf("plain http with an https binding: %+v", a)
	}
}

// The handshake tells byke the credentials' names, hosts and limits, never their values.
func TestTheRelayTellsBykeItsCredentialsNotTheirValues(t *testing.T) {
	g, srv := newFakeGateway(t)
	cfg := Config{Server: "ws" + strings.TrimPrefix(srv.URL, "http") + protocol.Path, Token: "bet_test", StateDir: t.TempDir(),
		Version: "test", Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Secrets: []Secret{{Name: "LLM", Value: fakeLLM, Hosts: []string{"api.llm.example:443"}, Models: []string{"small"}, TokensPerDay: 1000}}}
	r, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { _ = r.Run(ctx); close(stopped) }()
	defer func() { cancel(); <-stopped }()
	(<-g.sessions).Close()
	g.mu.Lock()
	defer g.mu.Unlock()
	raw := string(g.raws[0])
	if !strings.Contains(raw, `"secrets":[{"name":"LLM","hosts":["api.llm.example:443"],"headers":["Authorization","X-API-Key","api-key"],"rpm":120,`+
		`"models":["small"],"tokens_per_day":1000}]`) ||
		strings.Contains(raw, "fake-llm") {
		t.Fatalf("the enrollment said: %s", raw)
	}
}

func (u *usageBook) reservedFor(name string) int64 {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.inFlight[name]
}

// A credential goes only into the headers it names (case-insensitive), the defaults when it names none.
func TestOnlyItsHeadersCarryACredential(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { got = req.Header.Get("X-Custom") }))
	defer srv.Close()
	_, port, o := serverAt(t, srv)
	r, _ := httpRelay(t, "", nil, Secret{Name: "CUSTOM", Value: fakeERP, Hosts: []string{"http://127.0.0.1:" + itoa(port)}, Headers: []string{"X-Custom"}})
	if _, a, _ := do(t, r, o, protocol.HTTPCall{Method: "GET", URL: srv.URL, Headers: [][2]string{{"x-custom", "{{bridge.CUSTOM}}"}}}, ""); a.Code != "" ||
		got != fakeERP {
		t.Fatalf("its own header: %+v", a)
	}
	if _, a, _ := do(t, r, o, protocol.HTTPCall{Method: "GET", URL: srv.URL, Headers: [][2]string{{"Authorization", "{{bridge.CUSTOM}}"}}}, ""); a.Code != "secret_header" ||
		a.Error != "CUSTOM is filled in only in X-Custom" {
		t.Fatalf("another header: %+v", a)
	}
	if r.Secrets()[0].Headers[0] != "X-Custom" {
		t.Fatalf("reported: %+v", r.Secrets())
	}
}

// Every credential the relay holds is scrubbed from every answer: one the call didn't carry, and a call carrying none.
func TestEveryHeldCredentialIsScrubbedFromEveryAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("X-Stored", fakeLLM)
		_, _ = io.WriteString(w, "stored earlier: "+fakeERP+" and "+fakeLLM)
	}))
	defer srv.Close()
	_, port, o := serverAt(t, srv)
	here := "127.0.0.1:" + itoa(port)
	r, _ := httpRelay(t, "", []string{here}, Secret{Name: "ERP_TOKEN", Value: fakeERP, Hosts: []string{"erp.internal:443"}},
		Secret{Name: "LLM", Value: fakeLLM, Hosts: []string{"http://" + here}})
	want := "stored earlier: [bridge.ERP_TOKEN] and [bridge.LLM]"
	for _, headers := range [][][2]string{nil, {{"Authorization", "{{bridge.LLM}}"}}} {
		_, a, body := do(t, r, o, protocol.HTTPCall{Method: "GET", URL: srv.URL, Headers: headers}, "")
		if a.Code != "" || body != want || header(a, "X-Stored") != "[bridge.LLM]" {
			t.Fatalf("%v: %q %+v", headers, body, a)
		}
	}
}

// To a credential's host, nothing asks for part of an answer, or for another method or path than the one checked;
// the relay asks for gzip itself.
func TestACredentialsHostGetsNoPartsAndNoOverrides(t *testing.T) {
	var seen http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { seen = req.Header.Clone() }))
	defer srv.Close()
	_, port, o := serverAt(t, srv)
	here := "127.0.0.1:" + itoa(port)
	r, _ := httpRelay(t, "", []string{here}, Secret{Name: "ERP_TOKEN", Value: fakeERP, Hosts: []string{"http://" + here}})
	headers := [][2]string{{"Range", "bytes=0-3"}, {"If-Range", "x"}, {"X-HTTP-Method-Override", "DELETE"}, {"X-HTTP-Method", "DELETE"},
		{"X-Method-Override", "DELETE"}, {"X-Original-URL", "/admin"}, {"X-Rewrite-URL", "/admin"}, {"Accept-Encoding", "br"}, {"X-Kept", "1"}}
	for _, with := range [][][2]string{{{"Authorization", "{{bridge.ERP_TOKEN}}"}}, nil} {
		if _, a, _ := do(t, r, o, protocol.HTTPCall{Method: "GET", URL: srv.URL, Headers: append(with, headers...)}, ""); a.Code != "" {
			t.Fatalf("%+v", a)
		}
		for _, h := range guardedHeaders[1:] {
			if seen.Get(h) != "" {
				t.Fatalf("%s reached a credential's host (carrying it: %v)", h, with != nil)
			}
		}
		if seen.Get("Accept-Encoding") != "gzip" || seen.Get("X-Kept") != "1" {
			t.Fatalf("headers seen: %v", seen)
		}
	}
}

// No tunnel reaches a credential's host, by its name or by an address it resolves to.
func TestNoTunnelToACredentialsHost(t *testing.T) {
	host, port := echoServer(t)
	r, _ := httpRelay(t, "", []string{"127.0.0.0/8:*", "localhost:*"}, Secret{Name: "ERP_TOKEN", Value: fakeERP,
		Hosts: []string{"http://localhost:" + itoa(port)}})
	for _, h := range []string{"localhost", host} {
		gw, relaySide := net.Pipe()
		done := make(chan struct{})
		go func() { r.serve(relaySide); close(done) }()
		_ = protocol.WriteLine(gw, protocol.Open{Kind: protocol.KindConnect, Host: h, Port: port})
		var opened protocol.Opened
		if err := protocol.ReadLine(gw, &opened); err != nil || opened.OK || opened.Code != "not_allowed" ||
			!strings.Contains(opened.Error, "reached only through calls the relay makes itself (it is bound to a credential)") {
			t.Fatalf("a tunnel to %s: %+v %v", h, opened, err)
		}
		gw.Close()
		<-done
	}
	// Another port on the same host: a tunnel as before.
	otherHost, otherPort := echoServer(t)
	gw, relaySide := net.Pipe()
	go r.serve(relaySide)
	defer gw.Close()
	_ = protocol.WriteLine(gw, protocol.Open{Kind: protocol.KindConnect, Host: otherHost, Port: otherPort})
	var opened protocol.Opened
	if err := protocol.ReadLine(gw, &opened); err != nil || !opened.OK {
		t.Fatalf("another port: %+v %v", opened, err)
	}
}
