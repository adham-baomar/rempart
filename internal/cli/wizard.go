// internal/cli/wizard.go
//
// « rempart wizard » : assistant pas à pas (v3.3). Il pose quelques questions,
// compose les commandes ordinaires, les affiche pour qu'elles soient réutilisées
// telles quelles, puis les lance sur confirmation. Il ne fait rien que la ligne
// de commande ne fasse pas, ne demande aucun secret (le mot de passe reste saisi
// par « collect », masqué) et n'enregistre aucune réponse.

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	svc "github.com/adham-baomar/rempart/internal/app"
	"github.com/adham-baomar/rempart/internal/simulate"
	"github.com/adham-baomar/rempart/internal/snapcrypt"
)

func newWizardCommand(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "wizard",
		Short: "Assistant pas à pas : compose les commandes, les affiche et les lance",
		Long: `Pose quelques questions (but, authentification, sondes, chiffrement, tiering…),
affiche les commandes rempart correspondantes, puis les lance si vous confirmez.
Entrée garde la réponse proposée entre crochets ; Ctrl+C abandonne.

L'assistant ne demande aucun mot de passe et n'enregistre rien. Il exige un
terminal interactif : en script, utilisez directement les commandes affichées.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return a.runWizard(cmd) },
	}
}

// wizardGOOS est remplacée dans les tests.
var wizardGOOS = runtime.GOOS

// wizardCommand est une commande composée par l'assistant.
type wizardCommand struct {
	args []string
	// optional : un échec n'arrête pas la suite sans le demander (doctor).
	optional bool
}

type prompter struct {
	ctx context.Context
	in  io.Reader
	out io.Writer
	err error // première erreur de lecture : les questions suivantes sont muettes
}

// line lit une ligne octet par octet, pour ne rien consommer au-delà : la
// saisie masquée du mot de passe lit ensuite le même terminal.
func (p *prompter) line() (string, error) {
	type result struct {
		s   string
		err error
	}
	ch := make(chan result, 1)
	go func() {
		var b []byte
		one := make([]byte, 1)
		for {
			n, err := p.in.Read(one)
			if n == 1 {
				if one[0] == '\n' {
					ch <- result{s: string(b)}
					return
				}
				b = append(b, one[0])
			}
			if err != nil {
				ch <- result{string(b), err}
				return
			}
		}
	}()
	select {
	case <-p.ctx.Done():
		return "", p.ctx.Err()
	case r := <-ch:
		if errors.Is(r.err, io.EOF) && r.s != "" {
			r.err = nil
		}
		return strings.TrimSpace(r.s), r.err
	}
}

// say affiche un texte, sauf après un abandon (Ctrl+C, fin de saisie).
func (p *prompter) say(text string) {
	if p.err == nil {
		fmt.Fprintln(p.out, text)
	}
}

// ask pose une question ; def est rendue sur une réponse vide.
func (p *prompter) ask(question, def string) string {
	if p.err != nil {
		return def
	}
	if def != "" {
		question += " [" + def + "]"
	}
	fmt.Fprintf(p.out, "%s : ", question)
	s, err := p.line()
	if err != nil {
		p.err = err
		return def
	}
	if s == "" {
		return def
	}
	return s
}

func (p *prompter) yes(question string, def bool) bool {
	hint := "o/N"
	if def {
		hint = "O/n"
	}
	for p.err == nil {
		switch strings.ToLower(p.ask(question+" ("+hint+")", "")) {
		case "":
			return def
		case "o", "oui", "y", "yes":
			return true
		case "n", "non", "no":
			return false
		}
		fmt.Fprintln(p.out, "Répondre o ou n.")
	}
	return false
}

// choose propose une liste numérotée et rend l'indice retenu.
func (p *prompter) choose(question string, def int, options ...string) int {
	p.say(question)
	for i, o := range options {
		p.say(fmt.Sprintf("  %d) %s", i+1, o))
	}
	for p.err == nil {
		s := p.ask("Choix", strconv.Itoa(def+1))
		if n, err := strconv.Atoi(s); err == nil && n >= 1 && n <= len(options) {
			return n - 1
		}
		fmt.Fprintf(p.out, "Répondre par un nombre de 1 à %d.\n", len(options))
	}
	return def
}

const (
	goalAudit = iota
	goalDoctor
	goalAnalyze
	goalSimulate
)

func (a *app) runWizard(cmd *cobra.Command) error {
	src := a.secrets()
	if !src.isTerminal() {
		return newUsageError("wizard exige un terminal interactif ; en script, utiliser « collect » et « analyze »")
	}
	p := &prompter{ctx: cmd.Context(), in: src.stdin, out: a.stdout}
	goal := p.choose("Que voulez-vous faire ?", goalAudit,
		"Auditer un domaine (collecte puis analyse)",
		"Vérifier seulement les accès (doctor)",
		"Analyser le dernier snapshot de ce dossier",
		"Simuler des corrections sur le dernier snapshot")

	var cmds []wizardCommand
	var note string
	switch goal {
	case goalAudit, goalDoctor:
		conn, encrypted, forest := a.askCollect(p)
		if goal == goalDoctor {
			cmds = []wizardCommand{{args: append([]string{"doctor"}, conn...)}}
			break
		}
		if p.yes("Vérifier les accès avant la collecte (doctor) ?", true) {
			cmds = append(cmds, wizardCommand{args: append([]string{"doctor"}, conn...), optional: true})
		}
		cmds = append(cmds, wizardCommand{args: append([]string{"collect"}, conn...)})
		if encrypted {
			note = "Le snapshot sera chiffré : ce poste ne peut pas le relire. Analyse sur le poste qui détient la clé :\n  " +
				commandLine([]string{"analyze", "latest", "--identity", "<clé privée>", "--html", "rapport.html"})
			break
		}
		cmds = append(cmds, wizardCommand{args: askAnalyze(p, forest, "")})
	case goalAnalyze, goalSimulate:
		name, err := (&svc.Opener{}).Resolve(svc.Latest)
		if err != nil {
			return err
		}
		fmt.Fprintf(p.out, "Snapshot retenu : %s\n", name)
		var identity string
		if strings.HasSuffix(name, ".age") {
			identity = p.ask("Fichier de clé privée pour le déchiffrer", "")
		}
		forest := strings.HasPrefix(name, "rempart-foret-")
		if goal == goalAnalyze {
			cmds = []wizardCommand{{args: askAnalyze(p, forest, identity)}}
		} else {
			cmds = []wizardCommand{{args: askSimulate(p, forest, identity)}}
		}
	}
	if p.err != nil {
		return wizardAbort(p.err)
	}

	forwarded := forwardedFlags(cmd)
	fmt.Fprintln(p.out, "\nCommandes équivalentes, à conserver pour la prochaine fois :")
	for _, c := range cmds {
		fmt.Fprintln(p.out, "  "+commandLine(append(c.args, forwarded...)))
	}
	if note != "" {
		fmt.Fprintln(p.out, note)
	}
	if !p.yes("Lancer maintenant ?", true) {
		if p.err != nil {
			return wizardAbort(p.err)
		}
		return nil
	}
	return a.runWizardCommands(cmd.Context(), p, cmds, forwarded)
}

func wizardAbort(err error) error {
	if errors.Is(err, io.EOF) {
		return newUsageError("assistant abandonné")
	}
	return err
}

// askCollect pose les questions de connexion, communes à collect et doctor.
func (a *app) askCollect(p *prompter) (args []string, encrypted, forest bool) {
	domain := strings.ToLower(a.secrets().getenv("USERDNSDOMAIN"))
	for p.err == nil {
		if domain = p.ask("Nom DNS du domaine", domain); domain != "" {
			break
		}
	}
	args = []string{"--domain", domain}

	methods := []string{"kerberos", "ntlm"}
	labels := []string{"Kerberos (mot de passe ou keytab)", "NTLM (mot de passe)"}
	if wizardGOOS == "windows" {
		methods = append([]string{"sspi"}, methods...)
		labels = append([]string{"Session Windows en cours (sspi), la plus complète"}, labels...)
	}
	auth := methods[p.choose("Authentification :", 0, labels...)]
	args = append(args, "--auth", auth)
	if auth != "sspi" {
		p.say("Sans sspi (Windows), SYSVOL et les registres distants ne sont pas lus : des règles resteront non évaluées.")
		for p.err == nil {
			if user := p.ask("Compte d'audit (compte@domaine)", ""); user != "" {
				args = append(args, "-u", user)
				break
			}
		}
		if auth == "kerberos" {
			if keytab := p.ask("Keytab (Entrée : mot de passe demandé par collect)", ""); keytab != "" {
				args = append(args, "--keytab", keytab)
			}
		}
	}

	if forest = p.yes("Collecter tous les domaines de la forêt ?", false); forest {
		args = append(args, "--forest")
	}

	probes := []string{"", "web,pki", "all"}
	labels = []string{"aucune (collecte passive)", "web et pki : inscription web AD CS, CRL, AIA, OCSP",
		"all : les précédentes et RPC de coercition sur les DC (sspi)"}
	if auth != "sspi" {
		probes, labels = probes[:2], labels[:2]
	}
	if v := probes[p.choose("Sondes actives (avec l'accord écrit du responsable) :", 0, labels...)]; v != "" {
		args = append(args, "--probe", v)
	}
	if p.yes("Lire les SACL (le compte doit détenir SeSecurityPrivilege) ?", false) {
		args = append(args, "--collect-sacl")
	}
	if p.yes("Chiffrer le snapshot ?", false) {
		for p.err == nil {
			key := p.ask("Clé publique (fichier .pub de « rempart keygen », ou age1…)", "")
			if _, err := snapcrypt.Recipients([]string{key}); key == "" || err != nil {
				fmt.Fprintf(p.out, "Clé illisible : %v\n", err)
				continue
			}
			return append(args, "--encrypt-to", key), true, forest
		}
	}
	return args, false, forest
}

// askScope pose les questions d'analyse communes à analyze et simulate.
func askScope(p *prompter, askTiers bool) []string {
	var args []string
	for _, name := range strings.Split(p.ask("Comptes de secours, séparés par des virgules (Entrée : aucun)", ""), ",") {
		if name = strings.TrimSpace(name); name != "" {
			args = append(args, "--emergency-account", name)
		}
	}
	if askTiers && p.yes("Imposer les UO de tiering (sinon détection des UO nommées T0, T1, T2) ?", false) {
		for tier := range 3 {
			dn := p.ask(fmt.Sprintf("DN de l'UO Tier %d (Entrée : détection)", tier), "")
			if dn != "" {
				args = append(args, fmt.Sprintf("--tier%d-ou", tier), dn)
			}
		}
	}
	return args
}

func askAnalyze(p *prompter, forest bool, identity string) []string {
	args := []string{"analyze", svc.Latest}
	if identity != "" {
		args = append(args, "--identity", identity)
	}
	args = append(args, "--html", p.ask("Rapport HTML", "rapport.html"))
	// Les UO de tiering portent sur un seul domaine : pas en rapport de forêt.
	return append(args, askScope(p, !forest)...)
}

func askSimulate(p *prompter, forest bool, identity string) []string {
	args := []string{"simulate", svc.Latest}
	if identity != "" {
		args = append(args, "--identity", identity)
	}
	if forest {
		for p.err == nil {
			if d := p.ask("Domaine de la forêt à simuler", ""); d != "" {
				args = append(args, "--domain", d)
				break
			}
		}
	}
	n := "5"
	for p.err == nil {
		n = p.ask("Nombre de coupures à proposer", "5")
		if v, err := strconv.Atoi(n); err == nil && v >= 1 && v <= simulate.MaxSuggestions {
			break
		}
		fmt.Fprintf(p.out, "Répondre par un nombre de 1 à %d.\n", simulate.MaxSuggestions)
	}
	args = append(args, "--suggest", n)
	return append(args, askScope(p, true)...)
}

// forwardedFlags reprend les options globales données à l'assistant.
func forwardedFlags(cmd *cobra.Command) []string {
	var out []string
	for _, name := range []string{"log-level", "log-format", "log-file"} {
		if f := cmd.Flags().Lookup(name); f != nil && f.Changed {
			out = append(out, "--"+name, f.Value.String())
		}
	}
	if f := cmd.Flags().Lookup("inherit-permissions"); f != nil && f.Changed {
		out = append(out, "--inherit-permissions="+f.Value.String())
	}
	return out
}

var (
	plainArgWindows = regexp.MustCompile(`^[A-Za-z0-9._:/\\=,@-]+$`)
	plainArgUnix    = regexp.MustCompile(`^[A-Za-z0-9._:/=,@-]+$`)
)

// commandLine écrit la commande telle qu'on la colle dans PowerShell (Windows)
// ou dans un shell POSIX.
func commandLine(args []string) string {
	name, plain, escaped := "rempart", plainArgUnix, `'\''`
	if wizardGOOS == "windows" {
		name, plain, escaped = `.\rempart.exe`, plainArgWindows, `''`
	}
	out := []string{name}
	for _, a := range args {
		// « @ » en tête d'argument a un sens pour PowerShell.
		if !plain.MatchString(a) || strings.HasPrefix(a, "@") {
			a = "'" + strings.ReplaceAll(a, "'", escaped) + "'"
		}
		out = append(out, a)
	}
	return strings.Join(out, " ")
}

// runWizardCommands lance les commandes comme si elles avaient été tapées.
func (a *app) runWizardCommands(ctx context.Context, p *prompter, cmds []wizardCommand, forwarded []string) error {
	for i, c := range cmds {
		fmt.Fprintf(p.out, "\n== %s ==\n", c.args[0])
		if a.logSink != nil {
			_ = a.logSink.Close()
			a.logSink = nil
		}
		root := newRootCommand(a)
		root.SetArgs(append(append([]string(nil), c.args...), forwarded...))
		root.SetOut(a.stdout)
		root.SetErr(a.stderr)
		err := root.ExecuteContext(ctx)
		if err == nil {
			continue
		}
		if !c.optional || ctx.Err() != nil || i == len(cmds)-1 {
			return err
		}
		fmt.Fprintf(a.stderr, "rempart : %v\n", err)
		if !p.yes("Continuer quand même ?", false) {
			return err
		}
	}
	return nil
}
