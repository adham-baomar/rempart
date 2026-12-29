// internal/cli/progress.go
//
// Progression de « collect » sur un terminal : une ligne réécrite en place
// (étape, objets lus, durée). Pas de pourcentage, le total LDAP étant inconnu.
// Hors terminal, ou si une option de journalisation est donnée, les journaux
// restent comme avant.

package cli

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/adham-baomar/rempart/internal/collector"
)

// progressWidth : une ligne plus large serait repliée et ne se réécrirait plus.
const progressWidth = 79

type progressLine struct {
	mu    sync.Mutex
	w     io.Writer
	step  collector.Step
	start time.Time
	shown bool
}

func (p *progressLine) set(s collector.Step) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.step = s
	p.draw()
}

func (p *progressLine) draw() {
	if p.step.Total == 0 {
		return
	}
	text := fmt.Sprintf("[%d/%d] %s", p.step.N, p.step.Total, p.step.Label)
	if p.step.Domain != "" {
		text = p.step.Domain + " " + text
	}
	if p.step.Entries != nil {
		if n := p.step.Entries(); n > 0 {
			text += fmt.Sprintf(", %d objets LDAP", n)
		}
	}
	text += fmt.Sprintf(", %d s", int(time.Since(p.start).Seconds()))
	if r := []rune(text); len(r) > progressWidth {
		text = string(r[:progressWidth])
	}
	fmt.Fprint(p.w, "\r"+text+strings.Repeat(" ", progressWidth-utf8.RuneCountInString(text)))
	p.shown = true
}

func (p *progressLine) clear() {
	if p.shown {
		fmt.Fprint(p.w, "\r"+strings.Repeat(" ", progressWidth)+"\r")
		p.shown = false
	}
}

// Write efface la progression avant un avertissement, puis la redessine.
func (p *progressLine) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.clear()
	n, err := p.w.Write(b)
	p.draw()
	return n, err
}

// isTerminalWriter est remplacée dans les tests.
var isTerminalWriter = func(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// startProgress affiche la progression si stderr est un terminal. La fonction
// rendue efface la ligne ; elle peut être appelée plusieurs fois.
func (a *app) startProgress(cmd *cobra.Command, opts *collector.Options) func() {
	fl := cmd.Flags()
	if fl.Changed("log-level") || fl.Changed("log-format") || a.opts.logFile != "" || !isTerminalWriter(a.stderr) {
		return func() {}
	}
	p := &progressLine{w: a.stderr, start: time.Now()}
	// Seuls les avertissements et les erreurs s'intercalent.
	opts.Logger = slog.New(slog.NewTextHandler(p, &slog.HandlerOptions{Level: slog.LevelWarn}))
	opts.Progress = p.set

	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		t := time.NewTicker(200 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				p.mu.Lock()
				p.draw()
				p.mu.Unlock()
			}
		}
	})
	return sync.OnceFunc(func() {
		close(done)
		wg.Wait()
		p.mu.Lock()
		defer p.mu.Unlock()
		p.clear()
	})
}
