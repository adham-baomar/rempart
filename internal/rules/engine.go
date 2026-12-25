// internal/rules/engine.go
//
// Évaluation des règles sur un snapshot enrichi.
//
// Pour chaque règle :
//  1. si une source de target.requires manque au snapshot, la règle est « non
//     évaluée » (elle sortira du score au lieu de passer pour conforme) ;
//  2. condition.where est compilée par expr-lang avec le type exact des objets
//     de la collection : un champ mal orthographié est refusé à la compilation,
//     pas ignoré à l'exécution ;
//  3. chaque objet de la collection pour lequel la condition est vraie produit
//     une preuve : les champs de evidence.fields et le message, rendu par
//     text/template avec ces champs.
//
// Fonctions disponibles dans les conditions, en plus de celles d'expr :
//
//	hasFlag(valeur, drapeau)    vrai si tous les bits de drapeau sont présents
//	intersects(liste1, liste2)  vrai si les deux listes ont un élément commun
package rules

import (
	"fmt"
	"reflect"
	"sort"
	"strings"
	"text/template"

	"github.com/expr-lang/expr"
	"github.com/expr-lang/expr/vm"

	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/model"
)

// Statuts d'une règle.
const (
	StatusPass         = "pass"          // évaluée, aucun objet en défaut
	StatusFail         = "fail"          // au moins un objet en défaut
	StatusNotEvaluated = "not_evaluated" // source manquante ou collection non prise en charge
	StatusError        = "error"         // erreur d'évaluation (règle à corriger)
)

// Finding est le résultat d'une règle.
type Finding struct {
	Rule    *Rule   `json:"-"`
	RuleID  string  `json:"rule_id"`
	Status  string  `json:"status"`
	Reason  string  `json:"reason,omitempty"` // cause d'un statut not_evaluated ou error
	Checked int     `json:"checked"`          // objets examinés
	Matches []Match `json:"matches,omitempty"`
	// Unread : objets non évalués faute de donnée (condition.unknown).
	Unread []string `json:"unread,omitempty"`
}

// Match est un objet en défaut.
type Match struct {
	Object  string         `json:"object"` // nom lisible
	Tier0   bool           `json:"tier0"`  // objet privilégié (Tier 0)
	Fields  map[string]any `json:"fields"`
	Message string         `json:"message"`
}

// collections associe chaque collection à ses objets enrichis. Une collection
// absente de cette table n'est pas encore produite par l'enrichissement.
func collections(r *enrich.Result) map[string]any {
	return map[string]any{
		"domains":                  r.Domains,
		"external_tier0_members":   r.ExternalTier0Members,
		"forest_tier0_members":     r.ForestTier0Members,
		"forest_admin_groups":      r.ForestAdminGroups,
		"accounts":                 r.Accounts,
		"users":                    r.Users,
		"computers":                r.Computers,
		"groups":                   r.Groups,
		"cert_templates":           r.Templates,
		"cert_authorities":         r.Authorities,
		"control_paths":            r.ControlPaths,
		"attack_paths":             r.AttackPaths,
		"trusts":                   r.Trusts,
		"password_policies":        r.PasswordPolicies,
		"tier1_paths":              r.Tier1Paths,
		"member_servers":           r.MemberServers,
		"gpp_passwords":            r.GPPPasswords,
		"script_secrets":           r.ScriptSecrets,
		"gpo_user_rights":          r.GPOUserRights,
		"gpo_local_groups":         r.GPOLocalGroups,
		"dc_hardening":             r.DCHardening,
		"dc_event_logs":            r.DCEventLogs,
		"sacl_audit":               r.SACLChecks,
		"hybrid_assets":            r.HybridAssets,
		"audit_policy":             r.AuditPolicy,
		"host_hardening":           r.HostHardening,
		"web_enrollment":           r.WebEnrollment,
		"managed_service_accounts": r.ManagedServiceAccounts,
		"laps_readers":             r.LAPSReaders,
		"tier2_paths":              r.Tier2Paths,
		"delegations":              r.Delegations,
		"dmsa_creators":            r.DMSACreators,
		"directory_settings":       r.DirectorySettings,
		"kds_root_keys":            r.KDSRootKeys,
		"dc_subnets":               r.DCSubnets,
		"ad_backups":               r.ADBackups,
		"rodc_policies":            r.RODCPolicies,
		"dns_zones":                r.DNSZones,
		"crls":                     r.CRLs,
		"ntauth_certificates":      r.NTAuthCertificates,
		"pki_endpoints":            r.PKIEndpoints,
	}
}

// Compiled est une règle prête à être évaluée.
type Compiled struct {
	Rule     *Rule
	where    *vm.Program
	scope    *vm.Program // nil : tous les objets
	unknown  *vm.Program // nil : aucune donnée par objet à vérifier
	fields   []*vm.Program
	message  *template.Template
	elemType reflect.Type
}

var exprFunctions = []expr.Option{
	expr.Function("hasFlag", func(p ...any) (any, error) {
		v, err := toUint64(p[0])
		if err != nil {
			return nil, err
		}
		f, err := toUint64(p[1])
		if err != nil {
			return nil, err
		}
		return f != 0 && v&f == f, nil
	}, new(func(any, any) bool)),
	expr.Function("intersects", func(p ...any) (any, error) {
		a, b := reflect.ValueOf(p[0]), reflect.ValueOf(p[1])
		if !isList(a) || !isList(b) {
			return nil, fmt.Errorf("intersects attend deux listes")
		}
		set := map[any]bool{}
		for i := 0; i < a.Len(); i++ {
			set[a.Index(i).Interface()] = true
		}
		for i := 0; i < b.Len(); i++ {
			if set[b.Index(i).Interface()] {
				return true, nil
			}
		}
		return false, nil
	}, new(func(any, any) bool)),
}

var templateFuncs = template.FuncMap{
	"join": func(v any, sep string) string {
		rv := reflect.ValueOf(v)
		if !isList(rv) {
			return fmt.Sprint(v)
		}
		parts := make([]string, rv.Len())
		for i := range parts {
			parts[i] = fmt.Sprint(rv.Index(i).Interface())
		}
		return strings.Join(parts, sep)
	},
}

// Compile prépare une règle. elem est un objet exemple de sa collection.
func Compile(r *Rule) (*Compiled, error) {
	sample, ok := collections(&enrich.Result{})[r.Target.Collection]
	if !ok {
		return &Compiled{Rule: r}, nil // collection non prise en charge : non évaluée
	}
	elemType := reflect.TypeOf(sample).Elem()
	env := map[string]any{"obj": reflect.Zero(elemType).Interface()}
	opts := append([]expr.Option{expr.Env(env)}, exprFunctions...)

	where, err := expr.Compile(r.Condition.Where, append(opts, expr.AsBool())...)
	if err != nil {
		return nil, fmt.Errorf("%s : condition invalide : %w", r.ID, err)
	}
	c := &Compiled{Rule: r, where: where, elemType: elemType}
	if strings.TrimSpace(r.Condition.Scope) != "" {
		if c.scope, err = expr.Compile(r.Condition.Scope, append(opts, expr.AsBool())...); err != nil {
			return nil, fmt.Errorf("%s : portée invalide : %w", r.ID, err)
		}
	}
	if strings.TrimSpace(r.Condition.Unknown) != "" {
		if c.unknown, err = expr.Compile(r.Condition.Unknown, append(opts, expr.AsBool())...); err != nil {
			return nil, fmt.Errorf("%s : condition « unknown » invalide : %w", r.ID, err)
		}
	}
	for _, f := range r.Evidence.Fields {
		p, err := expr.Compile("obj."+f, opts...)
		if err != nil {
			return nil, fmt.Errorf("%s : champ de preuve %q inconnu pour la collection %s : %w", r.ID, f, r.Target.Collection, err)
		}
		c.fields = append(c.fields, p)
	}
	c.message, err = template.New(r.ID).Funcs(templateFuncs).Option("missingkey=error").Parse(r.Evidence.Message)
	if err != nil {
		return nil, fmt.Errorf("%s : message de preuve invalide : %w", r.ID, err)
	}
	return c, nil
}

// Evaluate applique une règle compilée.
func (c *Compiled) Evaluate(snap *model.Snapshot, er *enrich.Result) Finding {
	f := Finding{Rule: c.Rule, RuleID: c.Rule.ID}
	var missing []string
	for _, src := range c.Rule.Target.Requires {
		if !snap.Meta.HasSource(src) {
			missing = append(missing, src)
		}
	}
	if len(missing) > 0 {
		f.Status, f.Reason = StatusNotEvaluated, "source(s) non collectée(s) : "+strings.Join(missing, ", ")
		return f
	}
	if c.where == nil {
		f.Status, f.Reason = StatusNotEvaluated, "collection « "+c.Rule.Target.Collection+" » pas encore prise en charge"
		return f
	}
	if reason, ok := er.Unavailable[c.Rule.Target.Collection]; ok {
		f.Status, f.Reason = StatusNotEvaluated, reason
		return f
	}

	items := reflect.ValueOf(collections(er)[c.Rule.Target.Collection])
	f.Checked = items.Len()
	if n, ok := er.Examined[c.Rule.Target.Collection]; ok {
		f.Checked = n
	}
	inScope := 0
	for i := 0; i < items.Len(); i++ {
		obj := items.Index(i).Interface()
		env := map[string]any{"obj": obj}
		if c.scope != nil {
			in, err := expr.Run(c.scope, env)
			if err != nil {
				f.Status, f.Reason = StatusError, fmt.Sprintf("portée sur l'objet n°%d : %v", i, err)
				f.Matches = nil
				return f
			}
			if ok, _ := in.(bool); !ok {
				continue
			}
			inScope++
		}
		if c.unknown != nil {
			unread, err := expr.Run(c.unknown, env)
			if err != nil {
				f.Status, f.Reason = StatusError, fmt.Sprintf("« unknown » sur l'objet n°%d : %v", i, err)
				f.Matches, f.Unread = nil, nil
				return f
			}
			if ok, _ := unread.(bool); ok {
				f.Unread = append(f.Unread, objectName(obj))
				continue
			}
		}
		out, err := expr.Run(c.where, env)
		if err != nil {
			f.Status, f.Reason = StatusError, fmt.Sprintf("évaluation sur l'objet n°%d : %v", i, err)
			f.Matches = nil
			return f
		}
		if hit, _ := out.(bool); !hit {
			continue
		}
		m, err := c.match(obj, env)
		if err != nil {
			f.Status, f.Reason = StatusError, err.Error()
			f.Matches = nil
			return f
		}
		f.Matches = append(f.Matches, m)
	}
	if c.scope != nil {
		f.Checked = inScope
	}
	sort.SliceStable(f.Matches, func(i, j int) bool { return f.Matches[i].Object < f.Matches[j].Object })
	f.Status = StatusPass
	if len(f.Unread) > 0 {
		sort.Strings(f.Unread)
		f.Checked = max(f.Checked-len(f.Unread), 0)
		f.Status, f.Reason = StatusNotEvaluated, "donnée non lue, objet(s) non évalué(s) : "+strings.Join(f.Unread, ", ")
	}
	if len(f.Matches) > 0 {
		f.Status = StatusFail
	}
	return f
}

func (c *Compiled) match(obj any, env map[string]any) (Match, error) {
	m := Match{Fields: map[string]any{}}
	for i, p := range c.fields {
		v, err := expr.Run(p, env)
		if err != nil {
			return m, fmt.Errorf("champ de preuve %q : %w", c.Rule.Evidence.Fields[i], err)
		}
		m.Fields[c.Rule.Evidence.Fields[i]] = v
	}
	var b strings.Builder
	if err := c.message.Execute(&b, m.Fields); err != nil {
		return m, fmt.Errorf("message de preuve : %w", err)
	}
	m.Message = strings.TrimSpace(b.String())
	m.Object = objectName(obj)
	if f := reflect.ValueOf(obj).FieldByName("Privileged"); f.IsValid() && f.Kind() == reflect.Bool {
		m.Tier0 = f.Bool()
	}
	return m, nil
}

// objectName choisit un nom lisible : sAMAccountName, sinon name (ou le
// partenaire d'une approbation, l'URL d'un point d'inscription web).
func objectName(obj any) string {
	v := reflect.ValueOf(obj)
	for _, field := range []string{"SAMAccountName", "Name", "Partner", "URL"} {
		if f := v.FieldByName(field); f.IsValid() && f.Kind() == reflect.String && f.String() != "" {
			return f.String()
		}
	}
	return fmt.Sprint(obj)
}

func isList(v reflect.Value) bool {
	return v.IsValid() && (v.Kind() == reflect.Slice || v.Kind() == reflect.Array)
}

func toUint64(v any) (uint64, error) {
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return uint64(rv.Int()), nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return rv.Uint(), nil
	case reflect.Float64:
		return uint64(int64(rv.Float())), nil
	}
	return 0, fmt.Errorf("hasFlag attend des entiers, reçu %T", v)
}

// Engine regroupe les règles compilées.
type Engine struct {
	Compiled []*Compiled
}

// NewEngine compile toutes les règles ; la première erreur arrête tout.
func NewEngine(rules []*Rule) (*Engine, error) {
	e := &Engine{}
	for _, r := range rules {
		c, err := Compile(r)
		if err != nil {
			return nil, err
		}
		e.Compiled = append(e.Compiled, c)
	}
	return e, nil
}

// Run évalue toutes les règles.
func (e *Engine) Run(snap *model.Snapshot, er *enrich.Result) []Finding {
	out := make([]Finding, 0, len(e.Compiled))
	for _, c := range e.Compiled {
		out = append(out, c.Evaluate(snap, er))
	}
	return out
}
