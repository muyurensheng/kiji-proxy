//go:build integration && onnx

package pii

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/daulet/tokenizers"
)

func TestONNXModelDetectorWorkload(t *testing.T) {
	skipIfNoONNX(t)
	d, err := NewONNXModelDetectorSimple(testModelPath, testTokenizerPath)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	run := func(s string) []Entity {
		o, err := d.Detect(context.Background(), DetectorInput{Text: s})
		if err != nil {
			t.Fatal(err)
		}
		return o.Entities
	}
	for i := 0; i < 2; i++ {
		start := time.Now()
		for j := 0; j < 120; j++ {
			run(fmt.Sprintf("Please check the output of git status for module %d.", j))
		}
		t.Logf("120 segments pass %d: %v", i+1, time.Since(start))
	}
	for _, kb := range []int{1, 20, 100} {
		s := strings.Repeat("Check the current branch and run the unit tests. ", kb*24)[:kb*1024]
		start := time.Now()
		run(s)
		t.Logf("%d KiB: %v", kb, time.Since(start))
	}
	for _, s := range []string{"x := compute(12345)", "git checkout d9d4672", "<cwd>/private/tmp/cx.8xHtQS</cwd>", "session 01a2b239-79b1-77e3-89ab-5a6dba419196"} {
		if len(run(s)) != 0 {
			t.Error("unexpected developer identifier match")
		}
	}
	for i, s := range []string{"The password is Tiger#4471x", "我的登录密码改成了Tiger4471x", "root/Tiger4471x 可以登录服务器"} {
		want := "Tiger4471x"
		if i == 0 {
			want = "Tiger#4471x"
		}
		matches := run(s)
		if !slices.ContainsFunc(matches, func(e Entity) bool { return e.Label == "PASSWORD" && e.Text == want }) {
			t.Errorf("incomplete password %d", i)
		}
		if len(matches) > 0 {
			original := slices.Clone(matches)
			matches[0].Text = ""
			if !slices.Equal(original, run(s)) {
				t.Error("cache changed after caller mutation")
			}
		}
	}
}

func TestONNXModelDetectorTrace(t *testing.T) {
	skipIfNoONNX(t)
	d, err := NewONNXModelDetectorSimple(testModelPath, testTokenizerPath)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	calls, tokens := 0, 0
	d.observeRun = func(n int) { calls++; tokens += n }
	measure := func(name string, fields []string, want int) {
		calls, tokens = 0, 0
		start := time.Now()
		for _, s := range fields {
			if _, err := d.Detect(context.Background(), DetectorInput{Text: s}); err != nil {
				t.Fatal(err)
			}
		}
		elapsed := time.Since(start)
		rss, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(os.Getpid())).Output()
		if err != nil {
			rss = []byte("unavailable")
		}
		t.Logf("%s us=%d calls=%d tokens=%d rssKiB=%s payload=%d", name, elapsed.Microseconds(), calls, tokens, strings.TrimSpace(string(rss)), d.chunkCache.used)
		if want >= 0 && calls != want {
			t.Errorf("%s calls=%d want %d", name, calls, want)
		}
	}
	fields := make([]string, 123)
	for i := range fields {
		fields[i] = fmt.Sprintf("Please check the output of git status for module %d.", i)
	}
	measure("initial", fields[:120], 120)
	measure("replay", fields[:120], 0)
	slices.Reverse(fields[:120])
	measure("extended", fields, 3)
	for _, kb := range []int{1, 20, 100} {
		var b strings.Builder
		for i := 0; b.Len() < kb*1024; i++ {
			fmt.Fprintf(&b, "Check the current branch and run the unit tests for module %d in suite %d. ", i, kb)
		}
		s := b.String()[:kb*1024]
		measure(fmt.Sprintf("cold%d", kb), []string{s}, -1)
		if kb == 20 {
			measure("append", []string{s + " New test."}, -1)
			measure("edit", []string{s[:10240] + " test" + s[10240:]}, -1)
		}
	}
}

func TestONNXModelDetectorIncremental(t *testing.T) {
	skipIfNoONNX(t)
	newDetector := func() *ONNXModelDetectorSimple {
		d, err := NewONNXModelDetectorSimple(testModelPath, testTokenizerPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.Close() })
		return d
	}
	d, ref := newDetector(), newDetector()
	ctx := context.Background()
	calls := 0
	d.observeRun = func(int) { calls++ }
	seen := map[string]bool{}
	check := func(in DetectorInput) {
		t.Helper()
		enc := d.tokenizer.EncodeWithOptions(in.Text, true, tokenizers.WithReturnOffsets())
		chunks := chunkTokens(enc.IDs, enc.Offsets)
		want := 0
		for _, c := range chunks {
			k := fmt.Sprint(c.tokenIDs)
			if len(chunks) == 1 || !seen[k] {
				want++
			}
			if len(chunks) > 1 {
				seen[k] = true
			}
		}
		calls = 0
		got, err := d.Detect(ctx, in)
		if err != nil {
			t.Fatal(err)
		}
		if calls != want {
			t.Fatalf("runs=%d want=%d", calls, want)
		}
		// The reference starts cold for every field. Also compare every repeated
		// chunk with a separate runtime call, bypassing intra-field reuse.
		ref.cache = detectorLRU[detectionKey, []Entity]{}
		ref.chunkCache = detectorLRU[[32]byte, []float32]{}
		expected, err := ref.Detect(ctx, in)
		if err != nil {
			t.Fatal(err)
		}
		if len(chunks) > 1 && want < len(chunks) {
			for _, chunk := range chunks {
				cached, ok := d.chunkCache.get(chunkKey(chunk.tokenIDs))
				raw, err := ref.runChunk(chunk.tokenIDs)
				if err != nil || !ok || !slices.Equal(cached, raw) {
					t.Fatal("cached logits differ from independent inference")
				}
			}
		}
		if !slices.Equal(got.Entities, expected.Entities) {
			t.Fatal("cached entities differ from cold inference")
		}
		for _, e := range got.Entities {
			if in.Text[e.StartPos:e.EndPos] != e.Text {
				t.Fatal("stale offsets")
			}
		}
	}
	prefix := strings.Repeat(" test", 505)
	secret := " The password is Tiger#4471x. 我的登录密码改成了Tiger4471x。"
	suffix := strings.Repeat(" code", 1400)
	base := prefix + secret + suffix
	for _, s := range []string{base, base + " extra", prefix + " inserted" + secret + suffix, prefix[5:] + secret + suffix} {
		check(DetectorInput{Text: s})
	}
	check(DetectorInput{Text: base, EntityConfidenceThreshold: 0.99})
	check(DetectorInput{Text: base, Disabled: map[string]struct{}{"PASSWORD": {}}})
	spaced := strings.Replace(base, " The", "  The", 1)
	a, _ := d.tokenizer.Encode(base, true)
	b, _ := d.tokenizer.Encode(spaced, true)
	if !slices.Equal(a, b) {
		t.Fatal("expected identical IDs across whitespace change")
	}
	check(DetectorInput{Text: spaced})
	for _, n := range []int{511, 512, 513} {
		s := strings.Repeat(" test", n-2)
		ids, _ := d.tokenizer.Encode(s, true)
		if len(ids) != n {
			t.Fatalf("boundary input has %d tokens, want %d", len(ids), n)
		}
		check(DetectorInput{Text: s})
	}
	for _, entry := range d.cache.entries {
		for _, span := range entry.Value.(cacheEntry[detectionKey, []Entity]).value {
			if span.Text != "" {
				t.Fatal("cached plaintext")
			}
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := d.Detect(cancelled, DetectorInput{Text: base}); err != context.Canceled {
		t.Fatal("cancelled cache hit")
	}
	done := make(chan error, 1)
	go func() { done <- d.Close() }()
	_, _ = d.Detect(ctx, DetectorInput{Text: base})
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := d.Detect(ctx, DetectorInput{Text: base}); err == nil || d.cache.entries != nil || d.chunkCache.entries != nil {
		t.Fatal("closed detector retained cached results")
	}
}

func TestONNXModelDetectorRetry(t *testing.T) {
	skipIfNoONNX(t)
	d, err := NewONNXModelDetectorSimple(testModelPath, testTokenizerPath)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	in := DetectorInput{Text: strings.Repeat(" unit", 600)}
	ctx := context.Background()
	// Force the runtime to reject the preallocated output shape.
	d.numPIILabels++
	_, err = d.Detect(ctx, in)
	d.numPIILabels--
	if err == nil || len(d.cache.entries) != 0 || len(d.chunkCache.entries) != 0 {
		t.Fatal("failed inference populated a cache")
	}
	interrupted, cancel := context.WithCancel(ctx)
	defer cancel()
	calls := 0
	d.observeRun = func(int) { calls++; cancel() }
	if _, err = d.Detect(interrupted, in); err != context.Canceled || calls != 1 || len(d.cache.entries) != 0 {
		t.Fatal("inference did not stop between chunks")
	}
	if _, err = d.Detect(ctx, in); err != nil || calls < 2 {
		t.Fatalf("retry failed: %v", err)
	}
}
