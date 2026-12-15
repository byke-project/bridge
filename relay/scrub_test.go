package relay

import (
	"encoding/base64"
	"html"
	"strings"
	"testing"
)

// Fake values: a token with three kinds of punctuation, a cookie value with two.
const (
	fakeTok3   = "fake+tok/en=0123456789"
	fakeCookie = "fake+cookie=0123456789"
)

func scrubRelay(t *testing.T) *Relay {
	t.Helper()
	r, _ := httpRelay(t, "", nil, Secret{Name: "TOK", Value: fakeTok3, Hosts: []string{"api.example.com:443"}},
		Secret{Name: "SITE", Type: "cookies", Value: "sid=" + fakeCookie + "; lang=abcdefg", Hosts: []string{"app.example.com:443"}})
	return r
}

// Each encoding an answer may carry a credential in is scrubbed: JSON's \u, URLs' %xx in either case, HTML's
// entities, base64.
func TestScrubbingCoversEachEncoding(t *testing.T) {
	r := scrubRelay(t)
	b64 := func(enc *base64.Encoding, v string) string { return enc.EncodeToString([]byte(v)) }
	for _, tc := range []struct {
		name, form, want string
	}{
		// JSON
		{"json \\u lower", `fake+tok/en=0123456789`, "TOK"},
		{"json \\u upper", `fake+tok/en=0123456789`, "TOK"},
		{"json Gson-style", `fake+tok/en=0123456789`, "TOK"},
		{"json \\/", `fake+tok\/en=0123456789`, "TOK"},
		{"json mixed (two kinds)", `fake+cookie=0123456789`, "SITE"},
		{"json mixed, upper", `fake+cookie=0123456789`, "SITE"},
		// URLs
		{"url upper", "fake%2Btok%2Fen%3D0123456789", "TOK"},
		{"url lower", "fake%2btok%2fen%3d0123456789", "TOK"},
		{"url path-escaped", "fake+tok%2Fen=0123456789", "TOK"},
		{"url mixed case (two kinds)", "fake%2Bcookie%3d0123456789", "SITE"},
		{"url one escaped (two kinds)", "fake+cookie%3d0123456789", "SITE"},
		// HTML
		{"html hex upper", "fake&#x2B;tok&#x2F;en&#x3D;0123456789", "TOK"},
		{"html hex lower", "fake&#x2b;tok&#x2f;en&#x3d;0123456789", "TOK"},
		{"html decimal", "fake&#43;tok&#47;en&#61;0123456789", "TOK"},
		{"html named", "fake&plus;tok&sol;en&equals;0123456789", "TOK"},
		{"html/template", "fake&#43;tok/en=0123456789", "TOK"},
		{"handlebars", "fake+tok/en&#x3D;0123456789", "TOK"},
		{"html mixed (two kinds)", "fake&#43;cookie&#x3D;0123456789", "SITE"},
		{"html named and padded decimal", "fake&plus;cookie&#061;0123456789", "SITE"},
		// base64, alone
		{"base64 std", b64(base64.StdEncoding, fakeTok3), "TOK"},
		{"base64 std unpadded", b64(base64.RawStdEncoding, fakeTok3), "TOK"},
		{"base64 url", b64(base64.URLEncoding, fakeTok3), "TOK"},
		{"base64 url unpadded", b64(base64.RawURLEncoding, fakeTok3), "TOK"},
		{"base64 of a cookie", b64(base64.StdEncoding, fakeCookie), "SITE"},
	} {
		got := string(r.scrub([]byte("<p>" + tc.form + "</p>")))
		if got != "<p>[bridge."+tc.want+"]</p>" {
			t.Errorf("%s: %s", tc.name, got)
		}
	}
	// HTML's &amp; and &lt;: a value holding & and <.
	amp := "fake&tok<en-0123456789"
	ra, _ := httpRelay(t, "", nil, Secret{Name: "AMP", Value: amp, Hosts: []string{"api.example.com:443"}})
	for _, form := range []string{html.EscapeString(amp), "fake&amp;tok&lt;en-0123456789", "fake&#38;tok&#60;en-0123456789",
		"fake&#x26;tok&#x3C;en-0123456789"} {
		if got := string(ra.scrub([]byte(form))); got != "[bridge.AMP]" {
			t.Errorf("%s: %s", form, got)
		}
	}
}

// Inside a longer base64 text, a value starts at any of three offsets: each is scrubbed.
func TestScrubbingFindsAValueInsideBase64(t *testing.T) {
	r := scrubRelay(t)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		for _, before := range []string{"", "a", "ab", "abc", "Authorization: Bearer "} {
			text := enc.EncodeToString([]byte(before + fakeTok3 + " and after it"))
			if got := string(r.scrub([]byte(text))); !strings.Contains(got, "[bridge.TOK]") {
				t.Errorf("%q before it: %s", before, got)
			}
		}
	}
}

// The 8-character minimum holds: a shorter cookie value is never scrubbed, in any form; every form of a value at the
// minimum is at least as long.
func TestScrubbingKeepsItsMinimum(t *testing.T) {
	r := scrubRelay(t)
	text := "abcdefg " + base64.StdEncoding.EncodeToString([]byte("abcdefg")) + " " + `abcdefg`
	if got := string(r.scrub([]byte(text))); got != text {
		t.Fatalf("a 7-character value: %s", got)
	}
	for _, v := range []string{"12345678", "a+b/c=d!", "&<>\"'=+/"} {
		for _, f := range scrubForms(v) {
			if len(f) < minSecretLength {
				t.Errorf("%q: the form %q is shorter than %d", v, f, minSecretLength)
			}
		}
	}
	// A value's forms stay few enough to build a scrubber from hundreds of them.
	for _, v := range []string{fakeTok3, fakeCookie, "Bearer " + fakeTok3, "a!b@c#d$e%f^g&h*i(j)k"} {
		if n := len(scrubForms(v)); n > 160 {
			t.Errorf("%q: %d forms", v, n)
		}
	}
}
