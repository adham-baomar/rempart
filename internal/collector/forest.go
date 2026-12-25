// internal/collector/forest.go
//
// Collecte de forêt : un passage par domaine, chacun identique à une collecte
// simple (Run), assemblés dans un model.ForestBundle.
//
//  1. Le domaine de départ (--domain ou --server) est collecté en premier ; sa
//     partition de configuration donne la liste des domaines de la forêt et
//     leurs DC (source ldap_forest). Sans elle, la collecte de forêt échoue.
//  2. Chaque autre domaine est joint par découverte DNS, sinon par un DC
//     déclaré dans CN=Sites (RODC exclus), ou par le DC imposé avec
//     --domain-server. On ne passe au DC suivant que si la connexion elle-même
//     échoue : un refus d'authentification arrête le domaine, pour ne pas
//     multiplier les tentatives (verrouillage du compte d'audit).
//  3. Un domaine en échec est tracé dans Meta.Errors ; les autres continuent.
//
// Les données propres à la forêt lues hors LDAP (registre des autorités,
// inscription web AD CS) ne sont interrogées qu'une fois, avec le domaine de
// départ, puis recopiées dans les snapshots des autres domaines : la
// configuration AD CS est commune à toute la forêt.
package collector

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	ldapc "github.com/adham-baomar/rempart/internal/collector/ldap"
	"github.com/adham-baomar/rempart/internal/model"
)

// ForestOptions paramètre une collecte de forêt.
type ForestOptions struct {
	// Options : collecte du domaine de départ, et modèle des autres domaines.
	Options
	// DomainServers : DC à utiliser pour un domaine (clé : nom DNS en
	// minuscules), à la place de la découverte.
	DomainServers map[string]string
}

// RunForest collecte tous les domaines de la forêt du domaine de départ. Le
// fichier renvoyé peut être partiel : l'erreur dit alors combien de domaines
// manquent.
func RunForest(ctx context.Context, opts ForestOptions) (*model.ForestBundle, error) {
	log := opts.Logger
	if log == nil {
		log = slog.Default()
	}
	opts.Logger = log
	now := opts.now
	if now == nil {
		now = time.Now
	}
	started := now()

	first, firstErr := Run(ctx, opts.Options)
	if first == nil {
		return nil, firstErr
	}
	if first.Forest == nil {
		if firstErr == nil {
			firstErr = errors.New("partition de configuration illisible")
		}
		return nil, fmt.Errorf("domaines de la forêt introuvables depuis %s (%v) : relancer sans --forest pour collecter ce domaine seul", first.Domain.DNSName, firstErr)
	}

	b := &model.ForestBundle{
		SchemaVersion: model.SchemaVersion,
		Kind:          model.KindForest,
		Meta:          model.ForestMeta{ToolVersion: opts.ToolVersion, StartedAt: started.UTC()},
		Forest:        *first.Forest,
	}
	addError := func(domain string, err error) {
		b.Meta.Errors = append(b.Meta.Errors, model.DomainError{Domain: domain, Message: err.Error()})
	}

	for _, d := range b.Forest.Domains {
		if strings.EqualFold(d.DNSName, first.Domain.DNSName) {
			b.Domains = append(b.Domains, first)
			if firstErr != nil {
				addError(d.DNSName, firstErr)
			}
			continue
		}
		if d.Disabled {
			b.Meta.Warnings = append(b.Meta.Warnings, fmt.Sprintf("%s : domaine déclaré mais désactivé (crossRef Enabled=FALSE), non collecté", d.DNSName))
			continue
		}
		log.Info("collecte du domaine de la forêt", "domaine", d.DNSName)
		snap, err := collectForestDomain(ctx, opts, d, log)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if snap != nil {
			shareForestWide(first, snap)
			b.Domains = append(b.Domains, snap)
		}
		if err != nil {
			log.Error("domaine non collecté", "domaine", d.DNSName, "erreur", err)
			addError(d.DNSName, err)
		}
	}
	b.Meta.Duration = now().Sub(started)

	if n := len(b.Meta.Errors); n > 0 {
		return b, fmt.Errorf("%d domaine(s) de la forêt en échec ou incomplet(s) sur %d (voir les erreurs)", n, len(b.Forest.Domains))
	}
	return b, nil
}

// collectForestDomain collecte un domaine autre que celui de départ.
func collectForestDomain(ctx context.Context, opts ForestOptions, d model.ForestDomain, log *slog.Logger) (*model.Snapshot, error) {
	o := opts.Options
	o.LDAP.Domain = d.DNSName
	// Le nom TLS et le SPN donnés pour le DC de départ ne valent pas ailleurs.
	o.LDAP.TLS.ServerName = ""
	o.Credentials.SPN = ""
	// Une seule interrogation des autorités par forêt (voir shareForestWide).
	o.CARegistry.Enabled = false
	o.WebEnrollment.Enabled = false

	var candidates []string
	if s := opts.DomainServers[strings.ToLower(d.DNSName)]; s != "" {
		candidates = []string{s}
	} else {
		// "" = découverte DNS, puis les DC inscriptibles déclarés dans CN=Sites.
		candidates = append([]string{""}, d.WritableDCs()...)
	}

	base := o.Dialer
	if base == nil {
		base = DefaultDialer
	}
	var lastErr error
	for _, server := range candidates {
		o.LDAP.Server = server
		dialFailed := false
		o.Dialer = func(ctx context.Context, lo ldapc.Options) (Session, error) {
			s, err := base(ctx, lo)
			if err != nil {
				dialFailed = true
			}
			return s, err
		}
		snap, err := Run(ctx, o)
		if snap != nil || !dialFailed || ctx.Err() != nil {
			return snap, err
		}
		target := server
		if target == "" {
			target = "découverte DNS"
		}
		log.Warn("DC injoignable, essai suivant", "domaine", d.DNSName, "cible", target, "erreur", err)
		lastErr = fmt.Errorf("%s : %w", target, err)
	}
	return nil, fmt.Errorf("aucun DC joignable (%d essai(s)) ; dernier échec : %w", len(candidates), lastErr)
}

// shareForestWide recopie dans snap les données AD CS lues hors LDAP avec le
// domaine de départ (registre des autorités, inscription web), si snap a lu
// la même configuration AD CS.
func shareForestWide(first, snap *model.Snapshot) {
	if first.ADCS == nil || snap.ADCS == nil || !snap.Meta.HasSource(model.SourceLDAPADCS) {
		return
	}
	if first.Meta.HasSource(model.SourceRPCRegistry) {
		regs := map[string]*model.CARegistry{}
		for _, e := range first.ADCS.EnrollmentServices {
			regs[strings.ToLower(e.DN)] = e.Registry
		}
		complete := true
		for i := range snap.ADCS.EnrollmentServices {
			e := &snap.ADCS.EnrollmentServices[i]
			r, ok := regs[strings.ToLower(e.DN)]
			if !ok {
				complete = false
				continue
			}
			e.Registry = r
		}
		if complete {
			snap.Meta.Sources = append(snap.Meta.Sources, model.SourceRPCRegistry)
			snap.Meta.Stats["ca_registry"] = first.Meta.Stats["ca_registry"]
		}
	}
	// Les sondes sont celles de la demande, faite une fois pour la forêt.
	snap.Meta.Probes = first.Meta.Probes
	if first.Meta.HasSource(model.SourceHTTPCA) {
		snap.ADCS.WebEnrollment = first.ADCS.WebEnrollment
		snap.Meta.Sources = append(snap.Meta.Sources, model.SourceHTTPCA)
		snap.Meta.Stats["adcs_web"] = first.Meta.Stats["adcs_web"]
	}
}
