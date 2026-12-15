package relay

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// scrubForms are the forms an answer may carry a value in, each scrubbed: the value as it is and its token when it
// is "<Scheme> <token>"; and each of those as JSON writes it (\" and \\, \/, \u escapes in either case), as URLs do
// (%XX in either case), as HTML does (named, decimal and hex entities), and in base64 (standard and URL-safe, padded
// or not, alone or inside a longer base64 text). A value with at most maxMixed kinds of punctuation is covered in
// every mix of those escapes; one with more, in each escape applied throughout, and as the common encoders write it.
// None is shorter than minSecretLength. Longest first.
func scrubForms(value string) []string {
	bases := []string{value}
	if scheme, token, ok := strings.Cut(value, " "); ok && isToken(scheme) && len(token) >= minSecretLength && !strings.Contains(token, " ") {
		bases = append(bases, token)
	}
	seen := map[string]bool{}
	var out []string
	add := func(forms ...string) {
		for _, f := range forms {
			if len(f) >= minSecretLength && !seen[f] {
				seen[f] = true
				out = append(out, f)
			}
		}
	}
	for _, b := range bases {
		add(b)
		add(jsonForms(b)...)
		add(urlForms(b)...)
		add(htmlForms(b)...)
		add(base64Forms(b)...)
	}
	sort.SliceStable(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

// maxMixed is how many kinds of punctuation a value may hold to be covered in every mix of an encoding's escapes.
const maxMixed = 2

// isSpecial: an ASCII byte other than a letter or a digit, which encoders may escape.
func isSpecial(c byte) bool {
	return c < 0x80 && !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9')
}

// specials are v's special bytes, each once, in order.
func specials(v string) []byte {
	var out []byte
	for i := 0; i < len(v); i++ {
		if c := v[i]; isSpecial(c) && bytes.IndexByte(out, c) < 0 {
			out = append(out, c)
		}
	}
	return out
}

// mixes writes v in every mix of opts: each special byte written as one of opts(c), the same way wherever it is (as an
// encoder does). None when v holds no special byte, or more than maxMixed kinds.
func mixes(v string, opts func(c byte) []string) []string {
	sp := specials(v)
	if len(sp) == 0 || len(sp) > maxMixed {
		return nil
	}
	choices := make([][]string, len(sp))
	at := map[byte]int{}
	for i, c := range sp {
		choices[i], at[c] = opts(c), i
	}
	pick := make([]int, len(sp))
	var out []string
	for {
		var b strings.Builder
		for i := 0; i < len(v); i++ {
			if k, ok := at[v[i]]; ok {
				b.WriteString(choices[k][pick[k]])
			} else {
				b.WriteByte(v[i])
			}
		}
		out = append(out, b.String())
		k := 0
		for ; k < len(pick); k++ {
			if pick[k]++; pick[k] < len(choices[k]) {
				break
			}
			pick[k] = 0
		}
		if k == len(pick) {
			return out
		}
	}
}

// each writes v with every special byte c as enc(c) ("": as it is).
func each(v string, enc func(c byte) string) string {
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		if c := v[i]; isSpecial(c) && enc(c) != "" {
			b.WriteString(enc(c))
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func uniq(list []string) []string {
	var out []string
	for _, s := range list {
		if !contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// ── JSON ──────────────────────────────────────────────────────────────────────────────────────────────────────────

func jsonForms(v string) []string {
	marshal := func(escapeHTML bool) string {
		var b bytes.Buffer
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(escapeHTML)
		_ = e.Encode(v)
		s := strings.TrimSpace(b.String())
		return s[1 : len(s)-1]
	}
	safe, plain := marshal(true), marshal(false)
	out := []string{safe, strings.ReplaceAll(safe, "/", `\/`), plain, strings.ReplaceAll(plain, "/", `\/`),
		each(v, func(c byte) string { return fmt.Sprintf(`\u%04x`, c) }),
		each(v, func(c byte) string { return fmt.Sprintf(`\u%04X`, c) }),
		// Gson's HTML-safe escapes.
		each(v, func(c byte) string {
			switch c {
			case '<', '>', '&', '=', '\'':
				return fmt.Sprintf(`\u%04x`, c)
			}
			return jsonShort(c)
		}),
	}
	return append(out, mixes(v, func(c byte) []string {
		opts := []string{jsonShort(c), fmt.Sprintf(`\u%04x`, c), fmt.Sprintf(`\u%04X`, c)}
		if c == '/' {
			opts = append(opts, `\/`)
		}
		return uniq(opts)
	})...)
}

// jsonShort is c in a JSON string, escaped only as it must be.
func jsonShort(c byte) string {
	switch c {
	case '"':
		return `\"`
	case '\\':
		return `\\`
	}
	return string(c)
}

// ── URLs ──────────────────────────────────────────────────────────────────────────────────────────────────────────

func urlForms(v string) []string {
	upper := func(c byte) string { return fmt.Sprintf("%%%02X", c) }
	lower := func(c byte) string { return fmt.Sprintf("%%%02x", c) }
	// encodeURIComponent leaves these as they are.
	component := func(hex func(byte) string) func(byte) string {
		return func(c byte) string {
			if strings.IndexByte("-_.!~*'()", c) >= 0 {
				return ""
			}
			return hex(c)
		}
	}
	q, p := url.QueryEscape(v), url.PathEscape(v)
	out := []string{q, lowerPercents(q), p, lowerPercents(p), each(v, upper), each(v, lower), each(v, component(upper)),
		each(v, component(lower))}
	return append(out, mixes(v, func(c byte) []string { return []string{string(c), upper(c), lower(c)} })...)
}

// lowerPercents writes each %XX of s in lower case.
func lowerPercents(s string) string {
	b := []byte(s)
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' {
			b[i+1], b[i+2] = bytes.ToLower(b[i+1 : i+2])[0], bytes.ToLower(b[i+2 : i+3])[0]
		}
	}
	return string(b)
}

// ── HTML ──────────────────────────────────────────────────────────────────────────────────────────────────────────

// htmlNamed are HTML's named character references for the ASCII punctuation that has one.
var htmlNamed = map[byte]string{
	'&': "&amp;", '<': "&lt;", '>': "&gt;", '"': "&quot;", '\'': "&apos;", '=': "&equals;", '+': "&plus;", '/': "&sol;",
	'%': "&percnt;", '.': "&period;", ':': "&colon;", ';': "&semi;", ',': "&comma;", '!': "&excl;", '?': "&quest;",
	'@': "&commat;", '#': "&num;", '$': "&dollar;", '(': "&lpar;", ')': "&rpar;", '*': "&ast;", '[': "&lsqb;",
	']': "&rsqb;", '{': "&lcub;", '}': "&rcub;", '_': "&lowbar;", '|': "&vert;", '^': "&Hat;", '`': "&grave;",
	'\\': "&bsol;",
}

// htmlStyles are the escapes common encoders use, each for the bytes it names.
var htmlStyles = []map[byte]string{
	{'&': "&amp;", '<': "&lt;", '>': "&gt;", '\'': "&#39;", '"': "&#34;"},                                 // Go's html.EscapeString
	{'&': "&amp;", '<': "&lt;", '>': "&gt;", '\'': "&#39;", '"': "&quot;"},                                // lodash, Jinja, Rails
	{'&': "&amp;", '<': "&lt;", '>': "&gt;", '\'': "&#039;", '"': "&quot;"},                               // PHP's htmlspecialchars
	{'&': "&amp;", '<': "&lt;", '>': "&gt;", '\'': "&#39;", '"': "&#34;", '+': "&#43;"},                   // Go's html/template
	{'&': "&amp;", '<': "&lt;", '>': "&gt;", '\'': "&#x27;", '"': "&quot;", '`': "&#x60;", '=': "&#x3D;"}, // Handlebars
}

func htmlForms(v string) []string {
	dec := func(c byte) string { return fmt.Sprintf("&#%d;", c) }
	hexLower := func(c byte) string { return fmt.Sprintf("&#x%x;", c) }
	hexUpper := func(c byte) string { return fmt.Sprintf("&#x%X;", c) }
	namedOr := func(f func(byte) string) func(byte) string {
		return func(c byte) string {
			if n, ok := htmlNamed[c]; ok {
				return n
			}
			return f(c)
		}
	}
	var out []string
	for _, f := range []func(byte) string{dec, hexLower, hexUpper, namedOr(dec), namedOr(hexLower), namedOr(hexUpper)} {
		// Every special byte; and every one but those OWASP's encoders leave as they are.
		out = append(out, each(v, f), each(v, func(c byte) string {
			if strings.IndexByte(",.-_ ", c) >= 0 {
				return ""
			}
			return f(c)
		}))
	}
	for _, style := range htmlStyles {
		out = append(out, each(v, func(c byte) string { return style[c] }))
	}
	return append(out, mixes(v, func(c byte) []string {
		opts := []string{string(c)}
		if n, ok := htmlNamed[c]; ok {
			opts = append(opts, n)
		}
		opts = append(opts, dec(c), fmt.Sprintf("&#%03d;", c), hexLower(c), hexUpper(c))
		return uniq(opts)
	})...)
}

// ── base64 ────────────────────────────────────────────────────────────────────────────────────────────────────────

// base64Forms are v in base64, standard and URL-safe, padded and not; and, as it reads inside a longer base64 text
// (where it may start at any of three offsets), the characters that encode its bytes alone.
func base64Forms(v string) []string {
	var out []string
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		out = append(out, enc.EncodeToString([]byte(v)))
	}
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		for shift := range 3 {
			s := enc.EncodeToString(append(make([]byte, shift), v...))
			front := (8*shift + 5) / 6 // the characters that hold bits of the bytes before it
			back := 0
			if 8*(shift+len(v))%6 != 0 { // the last holds bits of the bytes after it
				back = 1
			}
			if front < len(s)-back {
				out = append(out, s[front:len(s)-back])
			}
		}
	}
	return out
}

// ── Scrubbing ─────────────────────────────────────────────────────────────────────────────────────────────────────

type scrubForm struct{ form, name string }

// scrubber scrubs answers of a set of forms: each in turn, longest first, or (past replacerFrom forms) in one pass
// that tries the longest first.
type scrubber struct {
	forms    []scrubForm
	replacer *strings.Replacer
	// A jar's: the values whose forms these are, and the version of the jar's values they were.
	covered map[string]bool
	version uint64
}

// replacerFrom is how many forms make one pass cheaper than a pass a form.
const replacerFrom = 32

func newScrubber(forms []scrubForm) *scrubber {
	sort.SliceStable(forms, func(i, j int) bool { return len(forms[i].form) > len(forms[j].form) })
	s := &scrubber{forms: forms}
	if len(forms) > replacerFrom {
		pairs := make([]string, 0, 2*len(forms))
		for _, f := range forms {
			pairs = append(pairs, f.form, "[bridge."+f.name+"]")
		}
		s.replacer = strings.NewReplacer(pairs...)
	}
	return s
}

func (s *scrubber) apply(b []byte) []byte {
	if s.replacer != nil {
		return []byte(s.replacer.Replace(string(b)))
	}
	return scrubWith(b, s.forms)
}

// scrubWith scrubs b of forms, each in turn, longest first.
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
