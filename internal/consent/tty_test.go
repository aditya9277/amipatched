package consent

import (
	"context"
	"errors"
	"io"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/aditya9277/amipatched/internal/model"
)

func ttyPrompt() prompt {
	p := testPlan(testStep("s1", model.RiskPatch))
	return buildPlanPrompt(p, p.Steps, "apply", "", false)
}

func TestAskCode(t *testing.T) {
	cases := []struct {
		name  string
		typed string
		want  error
		see   string
	}{
		{"right code", "ACDE\n", nil, "Approved."},
		{"case-insensitive", "  acde \n", nil, "Approved."},
		{"wrong then right", "ACDF\nACDE\n", nil, "2 tries left"},
		{"three wrong", "XXXX\nYYYY\nZZZZ\nACDE\n", ErrDeclined, "Cancelled"},
		{"enter cancels", "\n", ErrDeclined, "Cancelled"},
		{"no cancels", "no\n", ErrDeclined, "Cancelled"},
		{"end of input cancels", "", ErrDeclined, "Cancelled"},
		{"over-long line", strings.Repeat("A", 1000) + "\n", ErrDeclined, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			term := &fakeTerminal{in: strings.NewReader(c.typed)}
			err := askCode(context.Background(), term, ttyPrompt(), "ACDE", time.Minute)
			if !errors.Is(err, c.want) && err != c.want {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			out := term.out.String()
			if !strings.Contains(out, c.see) {
				t.Errorf("terminal output missing %q:\n%s", c.see, out)
			}
			if !strings.Contains(out, "Type ACDE and press Enter to approve") {
				t.Errorf("prompt missing:\n%s", out)
			}
			if !strings.Contains(out, "amipatched wants to update 1 thing") || !strings.Contains(out, "/opt/homebrew/bin/brew upgrade php@8.3") {
				t.Errorf("plan and commands must be printed before the code:\n%s", out)
			}
		})
	}
}

func TestAskCodeTimeoutAndCancel(t *testing.T) {
	r, w := io.Pipe() // nobody types anything
	defer w.Close()
	term := &fakeTerminal{in: r}
	if err := askCode(context.Background(), term, ttyPrompt(), "ACDE", 50*time.Millisecond); !errors.Is(err, ErrTimeout) {
		t.Errorf("got %v, want ErrTimeout", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r2, w2 := io.Pipe()
	defer w2.Close()
	if err := askCode(ctx, &fakeTerminal{in: r2}, ttyPrompt(), "ACDE", time.Minute); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v, want context.Canceled", err)
	}
}

func TestNewCode(t *testing.T) {
	counts := map[rune]int{}
	valid := regexp.MustCompile(`^[` + codeAlphabet + `]{4}$`)
	for range 5000 {
		c, err := newCode()
		if err != nil {
			t.Fatal(err)
		}
		if !valid.MatchString(c) {
			t.Fatalf("bad code %q", c)
		}
		for _, r := range c {
			counts[r]++
		}
	}
	for _, bad := range "0O1IL" {
		if strings.ContainsRune(codeAlphabet, bad) {
			t.Errorf("alphabet contains ambiguous %q", bad)
		}
	}
	// 20,000 characters over 24 symbols: ~833 each. Every symbol must show
	// up, and none wildly more often than the others (a modulo bias would).
	for _, r := range codeAlphabet {
		if counts[r] < 600 || counts[r] > 1100 {
			t.Errorf("symbol %q appeared %d times; distribution looks biased", r, counts[r])
		}
	}
	if len(codeAlphabet) < 20 {
		t.Errorf("alphabet too small: %d symbols", len(codeAlphabet))
	}
}
