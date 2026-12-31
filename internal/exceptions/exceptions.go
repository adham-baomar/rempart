// internal/exceptions/exceptions.go
//
// Acceptation de risque : un fichier exceptions.yaml (« rempart analyze
// --exceptions ») déclare des défauts connus et acceptés. Une exception est
// une décision de gestion du risque, pas un moyen de masquer un constat :
//
//   - elle vise UNE règle et des objets NOMMÉS (jamais une règle entière, ni
//     de joker) : un nouvel objet en défaut n'est donc jamais couvert ;
//   - elle porte une justification, un approbateur, une date d'approbation et
//     une échéance, tous obligatoires ; l'échéance est au plus 12 mois après
//     l'approbation ;
//   - une exception expirée est ignorée (les défauts reviennent dans le score)
//     et signalée ; une exception dont l'objet n'est plus en défaut est
//     signalée comme périmée, pour être retirée du fichier ;
//   - le constat reste dans le rapport (statut « fail », preuves intactes) :
//     seuls le score « avec exceptions » et le statut des exigences changent.
//
// Format (version 1) :
//
//	version: 1
//	exceptions:
//	  - id: EXC-001                    # identifiant unique
//	    rule: RMP-PRIV-004             # règle visée
//	    domain: corp.test              # facultatif : limite l'exception à ce domaine
//	    objects: [svc-backup, SRV-OLD] # noms tels qu'affichés dans la colonne « objet »
//	    justification: Compte hérité d'une application métier, remplacement planifié.
//	    approved_by: RSSI (nom ou fonction)
//	    approved_on: 2026-12-01
//	    expires: 2027-06-01
package exceptions

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/ssh"

	"github.com/adham-baomar/rempart/internal/evidence"
	"github.com/adham-baomar/rempart/internal/rules"
)

const (
	// FormatVersion est la seule version du format acceptée.
	FormatVersion = 1
	// MaxMonths est la durée maximale d'une exception, de l'approbation à l'échéance.
	MaxMonths = 12
	// WarnDays : une exception qui expire dans ce délai est signalée.
	WarnDays = 30
	// maxFileSize borne la lecture du fichier.
	maxFileSize = 4 << 20

	dateLayout = "2006-01-02"
)

// Statuts d'une exception pour un domaine analysé.
const (
	StatusActive     = "active"      // au moins un objet accepté
	StatusExpired    = "expired"     // échéance dépassée : ignorée
	StatusStale      = "stale"       // aucun objet visé n'est (ou n'est encore) en défaut
	StatusNotChecked = "not_checked" // règle non évaluée : impossible de vérifier
	StatusOutOfScope = "out_of_scope"
)

var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Exception est une exception déclarée dans le fichier.
type Exception struct {
	ID            string   `yaml:"id" json:"id"`
	Rule          string   `yaml:"rule" json:"rule"`
	Domain        string   `yaml:"domain,omitempty" json:"domain,omitempty"`
	Objects       []string `yaml:"objects" json:"objects"`
	Justification string   `yaml:"justification" json:"justification"`
	ApprovedBy    string   `yaml:"approved_by" json:"approved_by"`
	ApprovedOn    string   `yaml:"approved_on" json:"approved_on"`
	Expires       string   `yaml:"expires" json:"expires"`

	approved, expires time.Time
}

type fileDoc struct {
	Version    int         `yaml:"version"`
	Exceptions []Exception `yaml:"exceptions"`
}

// Ref identifie l'exception qui accepte un défaut.
type Ref struct {
	ID            string `json:"id"`
	Justification string `json:"justification"`
	ApprovedBy    string `json:"approved_by"`
	ApprovedOn    string `json:"approved_on"`
	Expires       string `json:"expires"`
}

// Set est un fichier d'exceptions validé.
type Set struct {
	Items []Exception
	// SHA256 est l'empreinte du fichier lu (traçabilité du rapport).
	SHA256 string
	// SignedBy et SignerKey : signataire vérifié (--exceptions-signers) ; vides
	// si la signature n'a pas été demandée.
	SignedBy  string
	SignerKey string
}

// Load lit et valide le fichier. known liste les règles chargées (une règle
// inconnue est une erreur, sauf pour une exception déjà expirée) ; now sert
// aux dates (futur, expiration).
func Load(path string, known map[string]bool, now time.Time) (*Set, error) {
	return LoadSigned(path, nil, known, now)
}

// LoadSigned fait de même et, si signers n'est pas vide, exige une signature
// valide de l'un d'eux dans <path>.sig (« rempart sign »). La signature porte
// sur les octets mêmes qui sont ensuite lus : le fichier n'est ouvert qu'une
// fois.
func LoadSigned(path string, signers []evidence.Signer, known map[string]bool, now time.Time) (*Set, error) {
	data, err := readBounded(path, maxFileSize)
	if err != nil {
		return nil, fmt.Errorf("exceptions illisibles : %w", err)
	}
	var signer evidence.Signer
	if len(signers) > 0 {
		sig, err := readBounded(path+".sig", evidence.MaxSignatureSize)
		if err != nil {
			return nil, fmt.Errorf("signature des exceptions illisible (signer le fichier avec « rempart sign ») : %w", err)
		}
		d, err := evidence.Hash(bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		if signer, err = evidence.Verify(sig, d, signers); err != nil {
			return nil, fmt.Errorf("%s : signature refusée : %w", path, err)
		}
	}
	s, err := Parse(data, known, now)
	if err != nil {
		return nil, fmt.Errorf("%s : %w", path, err)
	}
	s.SHA256 = fmt.Sprintf("%x", sha256.Sum256(data))
	if signer.Key != nil {
		s.SignedBy, s.SignerKey = signer.Name, ssh.FingerprintSHA256(signer.Key)
	}
	return s, nil
}

// readBounded lit un fichier d'au plus max octets.
func readBounded(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s : fichier trop gros (maximum %d octets)", path, max)
	}
	return data, nil
}

// Parse valide le contenu d'un fichier d'exceptions. Toutes les erreurs de
// validation sont rapportées d'un coup.
func Parse(data []byte, known map[string]bool, now time.Time) (*Set, error) {
	var doc fileDoc
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("exceptions : YAML invalide : %w", err)
	}
	var errs []string
	bad := func(i int, id, format string, a ...any) {
		label := fmt.Sprintf("exception n°%d", i+1)
		if id != "" {
			label = "exception " + id
		}
		errs = append(errs, label+" : "+fmt.Sprintf(format, a...))
	}
	if doc.Version != FormatVersion {
		return nil, fmt.Errorf("exceptions : « version: %d » attendue (champ absent ou version %d inconnue)", FormatVersion, doc.Version)
	}
	if len(doc.Exceptions) == 0 {
		return nil, errors.New("exceptions : aucune exception dans le fichier")
	}
	today := dayOf(now)
	seen := map[string]bool{}
	for i := range doc.Exceptions {
		e := &doc.Exceptions[i]
		e.ID = strings.TrimSpace(e.ID)
		e.Rule = strings.TrimSpace(e.Rule)
		e.Domain = strings.TrimSpace(e.Domain)
		e.Justification = strings.TrimSpace(e.Justification)
		e.ApprovedBy = strings.TrimSpace(e.ApprovedBy)
		e.ApprovedOn = strings.TrimSpace(e.ApprovedOn)
		e.Expires = strings.TrimSpace(e.Expires)

		switch {
		case e.ID == "":
			bad(i, "", "id obligatoire")
		case !idPattern.MatchString(e.ID):
			bad(i, e.ID, "id invalide (lettres, chiffres, . _ - ; 64 caractères au plus)")
		case seen[strings.ToLower(e.ID)]:
			bad(i, e.ID, "id en double")
		}
		seen[strings.ToLower(e.ID)] = true

		if e.Rule == "" {
			bad(i, e.ID, "rule obligatoire (une exception vise une règle)")
		}
		if e.Justification == "" {
			bad(i, e.ID, "justification obligatoire")
		}
		if e.ApprovedBy == "" {
			bad(i, e.ID, "approved_by obligatoire")
		}
		var err error
		if e.approved, err = parseDate(e.ApprovedOn); err != nil {
			bad(i, e.ID, "approved_on : %v", err)
		}
		if e.expires, err = parseDate(e.Expires); err != nil {
			bad(i, e.ID, "expires : %v", err)
		}
		if !e.approved.IsZero() && !e.expires.IsZero() {
			switch {
			case e.approved.After(today.AddDate(0, 0, 1)):
				bad(i, e.ID, "approved_on (%s) est dans le futur", e.ApprovedOn)
			case !e.expires.After(e.approved):
				bad(i, e.ID, "expires (%s) doit suivre approved_on (%s)", e.Expires, e.ApprovedOn)
			case e.expires.After(e.approved.AddDate(0, MaxMonths, 0)):
				bad(i, e.ID, "expires (%s) dépasse %d mois après approved_on (%s) : dernière échéance admise %s",
					e.Expires, MaxMonths, e.ApprovedOn, e.approved.AddDate(0, MaxMonths, 0).Format(dateLayout))
			}
		}

		// Objets : nommés, sans joker.
		clean := make([]string, 0, len(e.Objects))
		dup := map[string]bool{}
		for _, o := range e.Objects {
			o = strings.Join(strings.Fields(o), " ")
			switch {
			case o == "":
				bad(i, e.ID, "objet vide")
			case strings.ContainsAny(o, "*?"):
				bad(i, e.ID, "objet %q : les jokers (* ?) sont interdits, nommer chaque objet", o)
			case utf8.RuneCountInString(o) > 512:
				bad(i, e.ID, "objet trop long")
			case !dup[Normalize(o)]:
				dup[Normalize(o)] = true
				clean = append(clean, o)
			}
		}
		if len(e.Objects) == 0 {
			bad(i, e.ID, "objects obligatoire : une exception ne peut pas couvrir une règle entière")
		}
		e.Objects = clean

		expired := !e.expires.IsZero() && e.expires.Before(today)
		if e.Rule != "" && !known[e.Rule] && !expired {
			bad(i, e.ID, "règle %s inconnue", e.Rule)
		}
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("exceptions invalides :\n  - %s", strings.Join(errs, "\n  - "))
	}
	return &Set{Items: doc.Exceptions}, nil
}

// Marshal écrit un fichier d'exceptions au format lu par Parse. Il ne valide
// rien : relire le résultat avec Parse avant de l'enregistrer.
func Marshal(items []Exception) ([]byte, error) {
	return yaml.Marshal(fileDoc{Version: FormatVersion, Exceptions: items})
}

// Filter garde les exceptions dont la règle satisfait keep : « analyze » et
// « merge » partagent un même fichier et n'en traitent chacun qu'une partie.
func (s *Set) Filter(keep func(rule string) bool) *Set {
	out := &Set{SHA256: s.SHA256, SignedBy: s.SignedBy, SignerKey: s.SignerKey}
	for _, e := range s.Items {
		if keep(e.Rule) {
			out.Items = append(out.Items, e)
		}
	}
	return out
}

func parseDate(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, errors.New("obligatoire (AAAA-MM-JJ)")
	}
	t, err := time.Parse(dateLayout, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("%q n'est pas une date AAAA-MM-JJ", s)
	}
	return t, nil
}

// dayOf ramène un instant au jour (UTC) pour comparer des dates.
func dayOf(t time.Time) time.Time {
	y, m, d := t.UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

// Normalize met un nom d'objet sous forme comparable.
func Normalize(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

// ItemStatus est l'état d'une exception pour un domaine analysé.
type ItemStatus struct {
	Exception
	Status string `json:"status"`
	// Matched : objets visés actuellement en défaut et donc acceptés.
	Matched []string `json:"matched"`
	// Unmatched : objets visés qui ne sont plus en défaut (à retirer).
	Unmatched []string `json:"unmatched"`
	DaysLeft  int      `json:"days_left"`
}

// Applied est le résultat de l'application des exceptions à un domaine.
type Applied struct {
	Items    []ItemStatus `json:"items"`
	Warnings []string     `json:"warnings"`
	lookup   map[string]Ref
}

func key(rule, object string) string { return rule + "\x00" + Normalize(object) }

// Lookup indique si l'objet en défaut de la règle est accepté. Nil-safe.
func (a *Applied) Lookup(rule, object string) (Ref, bool) {
	if a == nil {
		return Ref{}, false
	}
	r, ok := a.lookup[key(rule, object)]
	return r, ok
}

// Count donne le nombre d'objets acceptés.
func (a *Applied) Count() int {
	if a == nil {
		return 0
	}
	return len(a.lookup)
}

// Apply confronte les exceptions aux constats d'un domaine. domain est le nom
// DNS du domaine analysé ; forest indique une analyse de forêt, où une
// exception sans domaine n'est pas signalée périmée domaine par domaine
// (voir ForestWarnings).
func (s *Set) Apply(domain string, findings []rules.Finding, now time.Time, forest bool) *Applied {
	a := &Applied{Items: []ItemStatus{}, Warnings: []string{}, lookup: map[string]Ref{}}
	today := dayOf(now)
	byRule := map[string]rules.Finding{}
	for _, f := range findings {
		byRule[f.RuleID] = f
	}
	for _, e := range s.Items {
		it := ItemStatus{Exception: e, Matched: []string{}, Unmatched: []string{}}
		it.DaysLeft = int(e.expires.Sub(today).Hours() / 24)
		if e.Domain != "" && !strings.EqualFold(e.Domain, domain) {
			it.Status = StatusOutOfScope
			a.Items = append(a.Items, it)
			continue
		}
		if e.expires.Before(today) {
			it.Status = StatusExpired
			a.Warnings = append(a.Warnings, fmt.Sprintf("exception %s expirée le %s (règle %s) : ignorée, les défauts correspondants comptent de nouveau dans le score", e.ID, e.Expires, e.Rule))
			a.Items = append(a.Items, it)
			continue
		}
		f, ok := byRule[e.Rule]
		if !ok || (f.Status != rules.StatusFail && f.Status != rules.StatusPass) {
			it.Status = StatusNotChecked
			why := "règle non chargée"
			if ok {
				why = "règle non évaluée"
			}
			a.Warnings = append(a.Warnings, fmt.Sprintf("exception %s : %s (%s), impossible de vérifier ses objets", e.ID, why, e.Rule))
			a.Items = append(a.Items, it)
			continue
		}
		failing := map[string]bool{}
		for _, m := range f.Matches {
			failing[Normalize(m.Object)] = true
		}
		ref := Ref{ID: e.ID, Justification: e.Justification, ApprovedBy: e.ApprovedBy, ApprovedOn: e.ApprovedOn, Expires: e.Expires}
		for _, o := range e.Objects {
			if failing[Normalize(o)] {
				it.Matched = append(it.Matched, o)
				if _, taken := a.lookup[key(e.Rule, o)]; !taken { // la première exception du fichier l'emporte
					a.lookup[key(e.Rule, o)] = ref
				}
			} else {
				it.Unmatched = append(it.Unmatched, o)
			}
		}
		// Un objet non lu n'est pas « plus en défaut ».
		var gone []string
		for _, o := range it.Unmatched {
			if !slices.ContainsFunc(f.Unread, func(u string) bool { return Normalize(u) == Normalize(o) }) {
				gone = append(gone, o)
			}
		}
		switch {
		case len(it.Matched) == 0 && len(gone) < len(it.Unmatched):
			it.Status = StatusNotChecked
			a.Warnings = append(a.Warnings, fmt.Sprintf("exception %s : objet non lu pour %s, impossible de vérifier ses objets", e.ID, e.Rule))
		case len(it.Matched) == 0:
			it.Status = StatusStale
			if !(forest && e.Domain == "") {
				a.Warnings = append(a.Warnings, fmt.Sprintf("exception %s périmée : aucun des objets visés n'est en défaut pour %s, à retirer du fichier", e.ID, e.Rule))
			}
		default:
			it.Status = StatusActive
			if len(gone) > 0 && !forest {
				a.Warnings = append(a.Warnings, fmt.Sprintf("exception %s : objet(s) plus en défaut pour %s (%s), à retirer du fichier", e.ID, e.Rule, strings.Join(gone, ", ")))
			}
			if it.DaysLeft <= WarnDays {
				a.Warnings = append(a.Warnings, fmt.Sprintf("exception %s expire dans %d jour(s) (%s) : à renouveler ou à corriger", e.ID, it.DaysLeft, e.Expires))
			}
		}
		a.Items = append(a.Items, it)
	}
	return a
}

// ForestWarnings signale, pour une analyse de forêt, les exceptions actives
// qui n'ont accepté aucun objet dans aucun domaine analysé (périmées), et
// celles qui visent un domaine absent de la collecte.
func (s *Set) ForestWarnings(domains []string, per []*Applied) []string {
	var out []string
	known := map[string]bool{}
	for _, d := range domains {
		known[strings.ToLower(d)] = true
	}
	for i, e := range s.Items {
		if e.Domain != "" && !known[strings.ToLower(e.Domain)] {
			out = append(out, fmt.Sprintf("exception %s : le domaine %s ne fait pas partie de la collecte", e.ID, e.Domain))
			continue
		}
		matched, active, checked := false, false, false
		for _, a := range per {
			if a == nil || i >= len(a.Items) {
				continue
			}
			switch it := a.Items[i]; it.Status {
			case StatusActive:
				matched, active, checked = true, true, true
			case StatusStale:
				active, checked = true, true
			}
		}
		if e.Domain == "" && checked && active && !matched {
			out = append(out, fmt.Sprintf("exception %s périmée : aucun des objets visés n'est en défaut pour %s dans la forêt, à retirer du fichier", e.ID, e.Rule))
		}
	}
	sort.Strings(out)
	return out
}

// Counts résume les états des exceptions d'un domaine.
func (a *Applied) Counts() (active, expired, stale int) {
	if a == nil {
		return
	}
	for _, it := range a.Items {
		switch it.Status {
		case StatusActive:
			active++
		case StatusExpired:
			expired++
		case StatusStale:
			stale++
		}
	}
	return
}
