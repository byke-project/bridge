// Package protocol is what byke bridge's relay and byke's bridge gateway say to each other.
//
// A relay runs inside a customer's network and dials out to the gateway over a WebSocket (wss://, so it needs no
// inbound port and works through the customer's outbound proxy). The two first shake hands in JSON text messages:
//
//	gateway → relay  Challenge {nonce}
//	relay → gateway  Enroll {one-time token, the relay's new public key, proof}   (the first time)
//	              or Hello {its certificate, proof}                               (every time after)
//	gateway → relay  Welcome {a certificate, new or renewed}  or  Refused {reason}
//
// The proof is the relay's Ed25519 signature over the gateway's nonce: the relay proves it holds its key inside the
// session, so a firewall that inspects TLS (and would break client certificates) doesn't break it. The certificate is
// byke's signature over the relay's identity and public key, short-lived and renewed while connected.
//
// Then the WebSocket carries a yamux session. The gateway opens a stream per connection it wants: a header line
// (Open) naming the target, the relay's answer line (Opened), then the bytes both ways. The relay reaches only what
// its own allow list names, whatever the gateway asks. A kafka stream (since v0.2.0) carries one call and its answer
// instead of bytes: the relay sends or reads the messages itself.
package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// Version is this protocol's; the WebSocket subprotocol names it.
const Version = "byke-bridge.v1"

// Path is where the gateway takes relays.
const Path = "/v1/relay"

// MaxLine is the most a handshake message or a stream header may be.
const MaxLine = 64 << 10

// Handshake messages, by Type.
const (
	TypeChallenge = "challenge"
	TypeEnroll    = "enroll"
	TypeHello     = "hello"
	TypeWelcome   = "welcome"
	TypeRefused   = "refused"
)

// Challenge is the gateway's first message: a nonce the relay signs.
type Challenge struct {
	Type    string `json:"type"`
	Nonce   []byte `json:"nonce"`
	Gateway string `json:"gateway,omitempty"`
}

// Relay says what a relay is: its version, its host's name and what its allow list lets it reach.
type Relay struct {
	Version  string   `json:"version"`
	Hostname string   `json:"hostname,omitempty"`
	Allow    []string `json:"allow,omitempty"`
	// Secrets are the credentials the relay holds (since v0.3.0): their names, hosts and limits, never their values.
	Secrets []SecretInfo `json:"secrets,omitempty"`
}

// SecretInfo describes one credential a relay holds, never its value.
type SecretInfo struct {
	// Name is what a call names it by: {{bridge.NAME}}.
	Name string `json:"name"`
	// Type is "cookies" for a cookie jar (since v0.4.0): {{bridge.NAME}} in a Cookie header is filled with the cookies
	// that match the request, and the cookies its hosts set are kept by the relay, never passed back. "": a token,
	// filled in as it is.
	Type string `json:"type,omitempty"`
	// Hosts are the only places it is ever sent to, as written: host:port (https only) or http://host:port.
	Hosts []string `json:"hosts"`
	// Headers are the only header names it is filled into (case-insensitive).
	Headers []string `json:"headers,omitempty"`
	// CA says whether it trusts its own authority (else the system's); a call carrying it ignores the call's CA.
	CA bool `json:"ca,omitempty"`
	// Paths, when set, narrow it to these methods and paths ("POST /v1/chat/completions").
	Paths []string `json:"paths,omitempty"`
	// RPM is its requests per minute.
	RPM int `json:"rpm"`
	// Models, when set, are the only models a JSON body may name (LLM-aware).
	Models []string `json:"models,omitempty"`
	// TokensPerDay, when set, caps the tokens its answers' usage may total in a UTC day (LLM-aware).
	TokensPerDay int64 `json:"tokens_per_day,omitempty"`
}

// Enroll is a new relay's answer: the one-time token from the Bridges page, its new public key, and its proof.
type Enroll struct {
	Type      string `json:"type"`
	Token     string `json:"token"`
	PublicKey []byte `json:"public_key"`
	Proof     []byte `json:"proof"`
	Relay     Relay  `json:"relay"`
}

// Hello is an enrolled relay's answer: its certificate and its proof.
type Hello struct {
	Type        string      `json:"type"`
	Certificate Certificate `json:"certificate"`
	Proof       []byte      `json:"proof"`
	Relay       Relay       `json:"relay"`
}

// Welcome lets a relay in, with a certificate to keep (new, renewed, or the one it has).
type Welcome struct {
	Type        string      `json:"type"`
	Certificate Certificate `json:"certificate"`
}

// Refused turns a relay away. Retry false: it will be turned away again until it is enrolled anew.
type Refused struct {
	Type   string `json:"type"`
	Reason string `json:"reason"`
	Retry  bool   `json:"retry"`
}

// Certificate is byke's word that a public key is a relay of an account's bridge, until it expires.
type Certificate struct {
	RelayID   string    `json:"relay_id"`
	Account   string    `json:"account"`
	Bridge    string    `json:"bridge"`
	PublicKey []byte    `json:"public_key"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
	// Issuer names the key that signed it (byke may hold several while one is rotated out).
	Issuer    string `json:"issuer"`
	Signature []byte `json:"signature,omitempty"`
}

// signed is what a certificate's signature covers: every field but the signature, in this order.
func (c Certificate) signed() []byte {
	c.Signature = nil
	b, _ := json.Marshal(c)
	return append([]byte(Version+" certificate\n"), b...)
}

// Sign signs c as issuer with key.
func (c *Certificate) Sign(issuer string, key ed25519.PrivateKey) {
	c.Issuer = issuer
	c.Signature = ed25519.Sign(key, c.signed())
}

// Verify checks c's signature against the issuers' keys and that it holds at now.
func (c Certificate) Verify(issuers map[string]ed25519.PublicKey, now time.Time) error {
	key, ok := issuers[c.Issuer]
	if !ok {
		return fmt.Errorf("signed by an unknown issuer %q", c.Issuer)
	}
	if len(c.PublicKey) != ed25519.PublicKeySize {
		return errors.New("its public key is not an Ed25519 key")
	}
	if !ed25519.Verify(key, c.signed(), c.Signature) {
		return errors.New("its signature does not verify")
	}
	if now.Before(c.IssuedAt.Add(-time.Minute)) || !now.Before(c.ExpiresAt) {
		return errors.New("it has expired")
	}
	return nil
}

// ProofMessage is what a relay signs to prove its key: the gateway's nonce, named.
func ProofMessage(nonce []byte) []byte {
	return []byte(Version + " proof\n" + base64.StdEncoding.EncodeToString(nonce))
}

// Prove signs nonce with key.
func Prove(key ed25519.PrivateKey, nonce []byte) []byte {
	return ed25519.Sign(key, ProofMessage(nonce))
}

// Proven says whether proof is pub's signature over nonce.
func Proven(pub []byte, nonce, proof []byte) bool {
	return len(pub) == ed25519.PublicKeySize && ed25519.Verify(ed25519.PublicKey(pub), ProofMessage(nonce), proof)
}

// Nonce is 32 random bytes.
func Nonce() []byte {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// Stream kinds.
const (
	// KindConnect asks the relay to connect to a target and carry the bytes.
	KindConnect = "connect"
	// KindControl carries the gateway's messages to the relay (a renewed certificate).
	KindControl = "control"
	// KindKafka asks the relay to send Kafka messages, or read them, itself (Kafka's clients can't go through a
	// tunnel): after Opened, the stream carries one KafkaCall line and the relay's one KafkaAnswer line. Since v0.2.0.
	KindKafka = "kafka"
	// KindHTTP asks the relay to make one HTTP request itself (since v0.3.0), filling the {{bridge.NAME}}
	// placeholders in its header values with the credentials it holds: after Opened, the stream carries one HTTPCall
	// line and its body (BodyLength bytes), then the relay's one HTTPAnswer line and its body.
	KindHTTP = "http"
)

// PlaceholderPattern is how a header value names a credential the relay holds: {{bridge.NAME}}, NAME of A-Z, a-z, 0-9, _.
const PlaceholderPattern = `\{\{\s*bridge\.([A-Za-z0-9_]+)\s*\}\}`

// MaxHTTPBody is the most an HTTP call's body may be; MaxHTTPAnswerBody the most its answer's.
const (
	MaxHTTPBody       = 32 << 20
	MaxHTTPAnswerBody = 64 << 20
)

// HTTPCall is what an http stream asks of the relay. Its body follows the line: exactly BodyLength bytes.
type HTTPCall struct {
	Method string `json:"method"`
	// URL is http:// or https://; placeholders are never filled in it.
	URL string `json:"url"`
	// Headers in the order sent; only their values may hold {{bridge.NAME}}.
	Headers    [][2]string `json:"headers,omitempty"`
	BodyLength int64       `json:"body_length"`
	// CA is the authority (PEM) the server's certificate chains to ("": the system's).
	CA        string `json:"ca,omitempty"`
	TimeoutMs int    `json:"timeout_ms"`
}

// HTTPAnswer is the relay's answer, its body following the line (BodyLength bytes). Refused: the relay's own check
// turned the call away (Code: not_allowed, unknown_secret, secret_host, secret_header, secret_path, rate_limited,
// model_not_allowed, token_cap; invalid_request for a call that can't be made, too_large for a body over MaxHTTPBody;
// Error says why in plain words) and no request was sent. Code unreachable / timeout / too_large: the request failed
// on the way; encoded_answer: an answer from a credential's host came in an encoding the relay can't read to scrub,
// so it was not passed on. Every credential value the relay holds is replaced by [bridge.NAME] in every answer. The
// answer to a call that used a cookies credential carries no Set-Cookie (since v0.4.0): the relay keeps those.
type HTTPAnswer struct {
	Status     int         `json:"status,omitempty"`
	Headers    [][2]string `json:"headers,omitempty"`
	BodyLength int64       `json:"body_length"`
	Refused    bool        `json:"refused,omitempty"`
	Code       string      `json:"code,omitempty"`
	Error      string      `json:"error,omitempty"`
	// Secrets names the credentials filled in, for both sides' records.
	Secrets []string `json:"secrets,omitempty"`
	// Model and tokens, when an LLM-aware credential was used and the answer said them.
	Model            string `json:"model,omitempty"`
	PromptTokens     int64  `json:"prompt_tokens,omitempty"`
	CompletionTokens int64  `json:"completion_tokens,omitempty"`
}

// KafkaCall is what a kafka stream asks of the relay: messages sent to a topic, or a topic read.
type KafkaCall struct {
	// Op is "send", "read" or "commit".
	Op string `json:"op"`
	// Brokers are the cluster's bootstrap brokers, host:port (each, and every broker the cluster names, must be in the
	// relay's allow list).
	Brokers  []string       `json:"brokers"`
	Topic    string         `json:"topic"`
	Messages []KafkaMessage `json:"messages,omitempty"`
	Read     *KafkaRead     `json:"read,omitempty"`
	Commit   *KafkaCommit   `json:"commit,omitempty"`
	SignIn   KafkaSignIn    `json:"sign_in"`
	// TLS: whether to speak TLS to the brokers, and the authority (PEM) their certificates chain to ("": the system's).
	TLS       bool   `json:"tls"`
	CA        string `json:"ca,omitempty"`
	TimeoutMs int    `json:"timeout_ms"`
}

// KafkaMessage is one message sent or read; key and value as their bytes (null: none).
type KafkaMessage struct {
	Partition   int32             `json:"partition,omitempty"`
	Offset      int64             `json:"offset,omitempty"`
	TimestampMs int64             `json:"timestamp_ms,omitempty"`
	Key         []byte            `json:"key"`
	Value       []byte            `json:"value"`
	Headers     map[string][]byte `json:"headers,omitempty"`
}

// KafkaRead is a read: a consumer group's next messages (from its committed offsets, or From), or a replay of one
// partition from an offset.
type KafkaRead struct {
	Group     string `json:"group,omitempty"`
	From      string `json:"from,omitempty"`
	Partition *int32 `json:"partition,omitempty"`
	Offset    *int64 `json:"offset,omitempty"`
	Max       int    `json:"max_messages"`
	WaitMs    int    `json:"max_wait_ms"`
	Commit    bool   `json:"commit"`
}

// KafkaCommit moves a consumer group's offsets: each the next offset to read in its partition, as Kafka commits it.
type KafkaCommit struct {
	Group   string        `json:"group"`
	Offsets []KafkaOffset `json:"offsets"`
}

// KafkaOffset is a partition's offset.
type KafkaOffset struct {
	Partition int32 `json:"partition"`
	Offset    int64 `json:"offset"`
}

// KafkaSignIn is how the relay signs in: SASL (PLAIN, SCRAM-SHA-256, SCRAM-SHA-512, OAUTHBEARER with a token), and a
// client certificate (PEM) for mutual TLS.
type KafkaSignIn struct {
	Mechanism   string            `json:"mechanism,omitempty"`
	Username    string            `json:"username,omitempty"`
	Password    string            `json:"password,omitempty"`
	Token       string            `json:"token,omitempty"`
	Extensions  map[string]string `json:"extensions,omitempty"`
	Certificate string            `json:"certificate,omitempty"`
	Key         string            `json:"key,omitempty"`
}

// KafkaAnswer is the relay's answer: OK and the messages (sent: where each went; read: what was read), or why not.
type KafkaAnswer struct {
	OK       bool           `json:"ok"`
	Code     string         `json:"code,omitempty"`
	Error    string         `json:"error,omitempty"`
	Topic    string         `json:"topic,omitempty"`
	Messages []KafkaMessage `json:"messages,omitempty"`
}

// Open is the first line the gateway writes on a stream.
type Open struct {
	Kind string `json:"kind"`
	// Target is the name the account registered it under; Host and Port where it is.
	Target string `json:"target,omitempty"`
	Host   string `json:"host,omitempty"`
	Port   int    `json:"port,omitempty"`
	// Call is the call's id (the run's event), for both sides' logs.
	Call string `json:"call,omitempty"`
}

// Opened is the relay's answer to a connect: OK, or why not (Code: not_allowed, unreachable, refused).
type Opened struct {
	OK    bool   `json:"ok"`
	Code  string `json:"code,omitempty"`
	Error string `json:"error,omitempty"`
}

// Address is Host:Port as dialled.
func (o Open) Address() string {
	if strings.Contains(o.Host, ":") {
		return fmt.Sprintf("[%s]:%d", o.Host, o.Port)
	}
	return fmt.Sprintf("%s:%d", o.Host, o.Port)
}

// WriteLine writes v as one JSON line.
func WriteLine(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// ReadLine reads one JSON line into v, at most MaxLine bytes, reading no further than its end (the bytes after it
// are the stream's).
func ReadLine(r io.Reader, v any) error {
	var line []byte
	b := make([]byte, 1)
	for {
		n, err := r.Read(b)
		if n == 1 {
			if b[0] == '\n' {
				break
			}
			line = append(line, b[0])
			if len(line) > MaxLine {
				return errors.New("a line longer than allowed")
			}
		}
		if err != nil {
			if err == io.EOF && len(line) > 0 {
				break
			}
			return err
		}
	}
	return json.Unmarshal(line, v)
}

// TypeOf reads a handshake message's type.
func TypeOf(raw []byte) string {
	var t struct {
		Type string `json:"type"`
	}
	_ = json.Unmarshal(raw, &t)
	return t.Type
}
