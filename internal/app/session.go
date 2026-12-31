// internal/app/session.go
//
// Préparation d'une analyse : règles (intégrées et de --rules-dir), exceptions,
// table des correctifs et provenance du rapport. Ce qui est prêt ici sert à
// tous les domaines analysés ensuite.
package app

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/evidence"
	"github.com/adham-baomar/rempart/internal/exceptions"
	"github.com/adham-baomar/rempart/internal/report"
	"github.com/adham-baomar/rempart/internal/rules"
)

// maxPatchTableSize borne la taille d'une table de correctifs.
const maxPatchTableSize = 4 << 20

// Config décrit une analyse à préparer. Les champs vides sont sans effet.
type Config struct {
	RulesDir                     string
	Exceptions, ExceptionSigners string
	PatchTable, PatchSigners     string
	Tier0OUs, Tier1OUs, Tier2OUs []string
	EmergencyAccounts            []string
}

// Session est une analyse prête à être lancée.
type Session struct {
	Engine     *rules.Engine
	Rules      []*rules.Rule
	Options    enrich.Options
	Exceptions *Exceptions
	Provenance *report.Provenance
}

// LoadRules charge les règles intégrées et, si dir n'est pas vide, celles du
// répertoire (même identifiant : la règle du répertoire remplace).
func LoadRules(dir string) ([]*rules.Rule, *rules.Engine, error) {
	var extra fs.FS
	if dir != "" {
		st, err := os.Stat(dir)
		if err != nil || !st.IsDir() {
			return nil, nil, Invalid("--rules-dir : répertoire %q introuvable", dir)
		}
		extra = os.DirFS(dir)
	}
	loaded, err := rules.Load(extra)
	if err != nil {
		return nil, nil, err
	}
	engine, err := rules.NewEngine(loaded)
	if err != nil {
		return nil, nil, err
	}
	return loaded, engine, nil
}

// Prepare charge tout ce qu'il faut pour analyser les fichiers lus (read).
func Prepare(c Config, read []report.InputFile) (*Session, error) {
	loaded, engine, err := LoadRules(c.RulesDir)
	if err != nil {
		return nil, err
	}
	prov := report.NewProvenance(read, loaded)
	prov.EmergencyAccounts, prov.Tier0OUs, prov.Tier1OUs, prov.Tier2OUs = c.EmergencyAccounts, c.Tier0OUs, c.Tier1OUs, c.Tier2OUs
	s := &Session{
		Engine:     engine,
		Rules:      loaded,
		Options:    enrich.Options{Tier0OUs: c.Tier0OUs, Tier1OUs: c.Tier1OUs, Tier2OUs: c.Tier2OUs, EmergencyAccounts: c.EmergencyAccounts},
		Provenance: prov,
	}
	var signers []evidence.Signer
	if c.ExceptionSigners != "" {
		if c.Exceptions == "" {
			return nil, Invalid("--exceptions-signers s'emploie avec --exceptions")
		}
		if signers, err = LoadSigners(c.ExceptionSigners, "des exceptions"); err != nil {
			return nil, err
		}
	}
	if c.Exceptions != "" {
		known := map[string]bool{}
		for _, r := range loaded {
			known[r.ID] = true
		}
		ent, err := rules.LoadEnterprise()
		if err != nil {
			return nil, err
		}
		for _, r := range ent {
			known[r.ID] = true
		}
		now := time.Now()
		set, err := exceptions.LoadSigned(c.Exceptions, signers, known, now)
		if err != nil {
			return nil, &InputError{Err: err}
		}
		// Les exceptions RMP-ENT sont celles de « rempart merge ».
		prov.ExceptionsSHA256 = set.SHA256
		prov.ExceptionsSignedBy, prov.ExceptionsKey = set.SignedBy, set.SignerKey
		set = set.Filter(func(rule string) bool { return !rules.IsEnterprise(rule) })
		s.Exceptions = &Exceptions{Set: set, Source: c.Exceptions, Now: now}
	}
	if s.Options.PatchTable, prov.PatchTable, err = LoadPatchTable(c.PatchTable, c.PatchSigners); err != nil {
		return nil, err
	}
	return s, nil
}

// LoadPatchTable lit une table signée des correctifs des DC ; nil, nil, nil
// sans fichier. La signature porte sur les octets mêmes qui sont ensuite lus.
func LoadPatchTable(path, signersPath string) (*enrich.PatchTable, *report.PatchSource, error) {
	switch {
	case path == "" && signersPath == "":
		return nil, nil, nil
	case path == "" || signersPath == "":
		return nil, nil, Invalid("--patch-table et --patch-signers s'emploient ensemble")
	}
	signers, err := LoadSigners(signersPath, "de la table")
	if err != nil {
		return nil, nil, err
	}
	data, err := ReadLimited(path, maxPatchTableSize)
	if err != nil {
		return nil, nil, Invalid("table des correctifs : %v", err)
	}
	sig, err := ReadLimited(path+SigSuffix, evidence.MaxSignatureSize)
	if err != nil {
		return nil, nil, Invalid("signature de la table des correctifs (signer avec « rempart sign ») : %v", err)
	}
	digests, err := evidence.Hash(bytes.NewReader(data))
	if err != nil {
		return nil, nil, err
	}
	signer, err := evidence.Verify(sig, digests, signers)
	if err != nil {
		return nil, nil, Invalid("%s : signature refusée : %v", path, err)
	}
	table, err := enrich.ParsePatchTable(data)
	if err != nil {
		return nil, nil, Invalid("%s : %v", path, err)
	}
	return table, &report.PatchSource{
		Date:     table.Date,
		SHA256:   fmt.Sprintf("%x", sha256.Sum256(data)),
		SignedBy: signer.Name,
		Key:      ssh.FingerprintSHA256(signer.Key),
	}, nil
}
