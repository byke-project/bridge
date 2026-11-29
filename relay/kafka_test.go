package relay

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kfake"

	"github.com/byke-project/bridge/protocol"
)

func kafkaRelay(t *testing.T, allow ...string) *Relay {
	t.Helper()
	r, err := New(Config{StateDir: t.TempDir(), Token: "enroll-me", Allow: allow})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func ptr[T any](v T) *T { return &v }

// The relay sends and reads itself, against a fake cluster: a group's next messages, committed, then the rest.
func TestKafkaSendAndReadInAGroup(t *testing.T) {
	c, err := kfake.NewCluster(kfake.NumBrokers(1), kfake.SeedTopics(1, "orders"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	brokers := c.ListenAddrs()
	r := kafkaRelay(t, "127.0.0.0/8:*")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	sent := r.kafkaCall(ctx, protocol.KafkaCall{Op: "send", Brokers: brokers, Topic: "orders", Messages: []protocol.KafkaMessage{
		{Key: []byte("a"), Value: []byte(`{"n":1}`), Headers: map[string][]byte{"h": []byte("x")}},
		{Key: []byte("b"), Value: []byte("two")}, {Value: []byte("3")}}})
	if !sent.OK || len(sent.Messages) != 3 {
		t.Fatalf("send: %+v", sent)
	}
	read := func(max int) protocol.KafkaAnswer {
		return r.kafkaCall(ctx, protocol.KafkaCall{Op: "read", Brokers: brokers, Topic: "orders",
			Read: &protocol.KafkaRead{Group: "byke", From: "earliest", Max: max, WaitMs: 2000, Commit: true}})
	}
	first := read(2)
	if !first.OK || len(first.Messages) != 2 || string(first.Messages[1].Value) != "two" || string(first.Messages[0].Headers["h"]) != "x" {
		t.Fatalf("first read: %+v", first)
	}
	second := read(10)
	if !second.OK || len(second.Messages) != 1 || string(second.Messages[0].Value) != "3" {
		t.Fatalf("second read (after the commit): %+v", second)
	}
	// A peek (commit false), then a commit of what it read: the next group read starts after it.
	peek := r.kafkaCall(ctx, protocol.KafkaCall{Op: "read", Brokers: brokers, Topic: "orders",
		Read: &protocol.KafkaRead{Group: "byke-2", From: "earliest", Max: 2, WaitMs: 2000}})
	if !peek.OK || len(peek.Messages) != 2 {
		t.Fatalf("peek: %+v", peek)
	}
	done := r.kafkaCall(ctx, protocol.KafkaCall{Op: "commit", Brokers: brokers, Topic: "orders",
		Commit: &protocol.KafkaCommit{Group: "byke-2", Offsets: []protocol.KafkaOffset{{Partition: 0, Offset: peek.Messages[1].Offset + 1}}}})
	if !done.OK || len(done.Messages) != 1 {
		t.Fatalf("commit: %+v", done)
	}
	after := r.kafkaCall(ctx, protocol.KafkaCall{Op: "read", Brokers: brokers, Topic: "orders",
		Read: &protocol.KafkaRead{Group: "byke-2", From: "earliest", Max: 10, WaitMs: 2000}})
	if !after.OK || len(after.Messages) != 1 || string(after.Messages[0].Value) != "3" {
		t.Fatalf("after the commit: %+v", after)
	}
	// A new group read at latest with nothing new is anchored at the end: a message written after it is the next read's.
	empty := r.kafkaCall(ctx, protocol.KafkaCall{Op: "read", Brokers: brokers, Topic: "orders",
		Read: &protocol.KafkaRead{Group: "byke-latest", From: "latest", Max: 10, WaitMs: 300}})
	if !empty.OK || len(empty.Messages) != 0 {
		t.Fatalf("an empty read: %+v", empty)
	}
	if sent := r.kafkaCall(ctx, protocol.KafkaCall{Op: "send", Brokers: brokers, Topic: "orders",
		Messages: []protocol.KafkaMessage{{Value: []byte("between reads")}}}); !sent.OK {
		t.Fatalf("send: %+v", sent)
	}
	next := r.kafkaCall(ctx, protocol.KafkaCall{Op: "read", Brokers: brokers, Topic: "orders",
		Read: &protocol.KafkaRead{Group: "byke-latest", From: "latest", Max: 10, WaitMs: 2000}})
	if !next.OK || len(next.Messages) != 1 || string(next.Messages[0].Value) != "between reads" {
		t.Fatalf("the message between two reads: %+v", next)
	}
	// The calls above kept their clients: one for the cluster, a consumer per topic and group (not one per call).
	if n := len(r.clients().kept); n < 2 || n > 4 {
		t.Fatalf("kept clients: %d", n)
	}
	replay := r.kafkaCall(ctx, protocol.KafkaCall{Op: "read", Brokers: brokers, Topic: "orders",
		Read: &protocol.KafkaRead{Partition: ptr(int32(0)), Offset: ptr(int64(1)), Max: 1, WaitMs: 2000}})
	if !replay.OK || len(replay.Messages) != 1 || string(replay.Messages[0].Key) != "b" {
		t.Fatalf("replay: %+v", replay)
	}
}

// A broker the allow list does not name is never dialled.
func TestKafkaBrokersOutsideTheAllowListAreRefused(t *testing.T) {
	c, err := kfake.NewCluster(kfake.NumBrokers(1), kfake.SeedTopics(1, "orders"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := kafkaRelay(t, "db.internal:5432")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	a := r.kafkaCall(ctx, protocol.KafkaCall{Op: "send", Brokers: c.ListenAddrs(), Topic: "orders",
		Messages: []protocol.KafkaMessage{{Value: []byte("x")}}})
	if a.OK || a.Code != "not_allowed" {
		t.Fatalf("expected not_allowed, got %+v", a)
	}
}

// Against a real cluster with SCRAM over TLS (the bridge's proof containers), when BYKE_BRIDGE_PROOF names their folder.
func TestKafkaOverTlsWithScram(t *testing.T) {
	dir := os.Getenv("BYKE_BRIDGE_PROOF")
	if dir == "" {
		t.Skip("BYKE_BRIDGE_PROOF names the proof's folder")
	}
	ca, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	r := kafkaRelay(t, "localhost:39093")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	topic := "relay-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	signIn := protocol.KafkaSignIn{Mechanism: "SCRAM-SHA-256", Username: "admin", Password: "proof-kafka-pw"}
	sent := r.kafkaCall(ctx, protocol.KafkaCall{Op: "send", Brokers: []string{"localhost:39093"}, Topic: topic, TLS: true, CA: string(ca),
		SignIn: signIn, Messages: []protocol.KafkaMessage{{Key: []byte("k"), Value: []byte(`{"via":"relay"}`)}}})
	if !sent.OK {
		t.Fatalf("send: %+v", sent)
	}
	read := r.kafkaCall(ctx, protocol.KafkaCall{Op: "read", Brokers: []string{"localhost:39093"}, Topic: topic, TLS: true, CA: string(ca),
		SignIn: signIn, Read: &protocol.KafkaRead{Group: "relay-proof", From: "earliest", Max: 10, WaitMs: 5000, Commit: true}})
	if !read.OK || len(read.Messages) != 1 || string(read.Messages[0].Value) != `{"via":"relay"}` {
		t.Fatalf("read: %+v", read)
	}
	wrong := r.kafkaCall(ctx, protocol.KafkaCall{Op: "send", Brokers: []string{"localhost:39093"}, Topic: topic, TLS: true, CA: string(ca),
		SignIn:   protocol.KafkaSignIn{Mechanism: "SCRAM-SHA-256", Username: "admin", Password: "nope"},
		Messages: []protocol.KafkaMessage{{Value: []byte("x")}}})
	if wrong.OK || wrong.Code != "kafka_auth_failed" {
		t.Fatalf("a wrong password: %+v", wrong)
	}
	untrusted := r.kafkaCall(ctx, protocol.KafkaCall{Op: "send", Brokers: []string{"localhost:39093"}, Topic: topic, TLS: true,
		SignIn: signIn, Messages: []protocol.KafkaMessage{{Value: []byte("x")}}})
	if untrusted.OK || untrusted.Code != "kafka_tls_failed" {
		t.Fatalf("an untrusted certificate: %+v", untrusted)
	}
}

// A kafka stream, as the gateway opens it: the cluster's address checked, then one call and its answer.
func TestAKafkaStreamCarriesOneCallAndItsAnswer(t *testing.T) {
	c, err := kfake.NewCluster(kfake.NumBrokers(1), kfake.SeedTopics(1, "orders"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	seed := c.ListenAddrs()[0]
	host, portText, _ := net.SplitHostPort(seed)
	port, _ := strconv.Atoi(portText)
	g, srv := newFakeGateway(t)
	cfg := Config{Server: "ws" + strings.TrimPrefix(srv.URL, "http") + protocol.Path, Token: "bet_test", StateDir: t.TempDir(),
		Allow: []string{seed}, Version: "test", Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	r, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx)
	s := <-g.sessions

	st, err := s.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := protocol.WriteLine(st, protocol.Open{Kind: protocol.KindKafka, Target: "kafka", Host: host, Port: port, Call: "c1"}); err != nil {
		t.Fatal(err)
	}
	var o protocol.Opened
	if err := protocol.ReadLine(st, &o); err != nil || !o.OK {
		t.Fatalf("opened: %+v %v", o, err)
	}
	if err := protocol.WriteLine(st, protocol.KafkaCall{Op: "send", Brokers: []string{seed}, Topic: "orders", TimeoutMs: 10000,
		Messages: []protocol.KafkaMessage{{Value: []byte("via the stream")}}}); err != nil {
		t.Fatal(err)
	}
	var a protocol.KafkaAnswer
	if err := protocol.ReadLine(st, &a); err != nil || !a.OK || len(a.Messages) != 1 {
		t.Fatalf("answer: %+v %v", a, err)
	}
	st.Close()

	// A cluster its list doesn't name: refused before any call.
	st2, _ := s.OpenStream()
	_ = protocol.WriteLine(st2, protocol.Open{Kind: protocol.KindKafka, Target: "kafka", Host: "10.9.9.9", Port: 9092, Call: "c2"})
	var o2 protocol.Opened
	if err := protocol.ReadLine(st2, &o2); err != nil || o2.OK || o2.Code != "not_allowed" {
		t.Fatalf("not allowed: %+v %v", o2, err)
	}
}
