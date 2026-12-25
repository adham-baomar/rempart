// internal/collector/ldap/convert.go
//
// Lecture typée des attributs d'une entrée LDAP AD. Une valeur mal formée ne
// fait pas échouer la collecte : elle est ignorée et l'anomalie est mémorisée
// (attrReader.errs), pour être remontée dans les avertissements du snapshot.
package ldap

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

type attrReader struct {
	e    *goldap.Entry
	errs []string
}

func newAttrReader(e *goldap.Entry) *attrReader { return &attrReader{e: e} }

func (r *attrReader) fail(attr string, err error) {
	r.errs = append(r.errs, fmt.Sprintf("%s : attribut %s : %v", r.e.DN, attr, err))
}

func (r *attrReader) str(attr string) string { return r.e.GetEqualFoldAttributeValue(attr) }

func (r *attrReader) strs(attr string) []string {
	v := r.e.GetEqualFoldAttributeValues(attr)
	if len(v) == 0 {
		return nil
	}
	return v
}

func (r *attrReader) raw(attr string) []byte {
	v := r.e.GetEqualFoldRawAttributeValue(attr)
	if len(v) == 0 {
		return nil
	}
	return v
}

func (r *attrReader) count(attr string) int { return len(r.e.GetEqualFoldRawAttributeValues(attr)) }

// int64v lit un entier ; ok = faux si l'attribut est absent ou invalide.
func (r *attrReader) int64v(attr string) (int64, bool) {
	s := r.str(attr)
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil {
		r.fail(attr, err)
		return 0, false
	}
	return v, true
}

func (r *attrReader) intv(attr string) int {
	v, _ := r.int64v(attr)
	return int(v)
}

// uint32v lit un entier 32 bits qu'AD peut renvoyer signé (userAccountControl,
// groupType, msPKI-*) : -2147483646 devient 0x80000002.
func (r *attrReader) uint32v(attr string) (uint32, bool) {
	v, ok := r.int64v(attr)
	if !ok {
		return 0, false
	}
	if v < -1<<31 || v > 1<<32-1 {
		r.fail(attr, fmt.Errorf("valeur hors de 32 bits : %d", v))
		return 0, false
	}
	return uint32(v), true
}

func (r *attrReader) boolv(attr string) bool { return strings.EqualFold(r.str(attr), "TRUE") }

// adminCount vaut 1 quand SDProp a protégé l'objet.
func (r *attrReader) adminCount() bool {
	v, _ := r.int64v("adminCount")
	return v != 0
}

func (r *attrReader) fileTime(attr string) *time.Time {
	v, ok := r.int64v(attr)
	if !ok {
		return nil
	}
	return model.FileTimeToTime(v)
}

func (r *attrReader) interval(attr string) time.Duration {
	v, ok := r.int64v(attr)
	if !ok {
		return 0
	}
	return model.IntervalToDuration(v)
}

func (r *attrReader) generalized(attr string) *time.Time {
	s := r.str(attr)
	if s == "" {
		return nil
	}
	t, err := ParseGeneralizedTime(s)
	if err != nil {
		r.fail(attr, err)
		return nil
	}
	return &t
}

func (r *attrReader) sid(attr string) winsec.SID {
	b := r.raw(attr)
	if b == nil {
		return winsec.SID{}
	}
	s, err := winsec.SIDFromBytes(b)
	if err != nil {
		r.fail(attr, err)
		return winsec.SID{}
	}
	return s
}

func (r *attrReader) sids(attr string) []winsec.SID {
	var out []winsec.SID
	for _, b := range r.e.GetEqualFoldRawAttributeValues(attr) {
		s, err := winsec.SIDFromBytes(b)
		if err != nil {
			r.fail(attr, err)
			continue
		}
		out = append(out, s)
	}
	return out
}

func (r *attrReader) guid(attr string) winsec.GUID {
	b := r.raw(attr)
	if b == nil {
		return winsec.GUID{}
	}
	g, err := winsec.GUIDFromBytes(b)
	if err != nil {
		r.fail(attr, err)
		return winsec.GUID{}
	}
	return g
}

// object lit les attributs communs à tout objet.
func (r *attrReader) object() model.Object {
	return model.Object{
		DN:                 r.e.DN,
		GUID:               r.guid("objectGUID"),
		Name:               r.str("name"),
		ObjectClass:        r.strs("objectClass"),
		WhenCreated:        r.generalized("whenCreated"),
		WhenChanged:        r.generalized("whenChanged"),
		SecurityDescriptor: r.raw(AttrSecurityDescriptor),
	}
}

// principal lit les attributs communs aux objets porteurs d'un SID.
func (r *attrReader) principal() model.Principal {
	return model.Principal{
		Object:         r.object(),
		SID:            r.sid("objectSid"),
		SAMAccountName: r.str("sAMAccountName"),
		Description:    r.str("description"),
		AdminCount:     r.adminCount(),
		MemberOf:       r.strs("memberOf"),
		SIDHistory:     r.sids("sIDHistory"),
	}
}

// account lit les attributs d'authentification (utilisateurs et ordinateurs).
func (r *attrReader) account() model.Account {
	uac, _ := r.uint32v("userAccountControl")
	pgid, _ := r.uint32v("primaryGroupID")
	a := model.Account{
		UserAccountControl:    uac,
		UACFlags:              model.UACFlagNames(uac),
		Enabled:               uac&model.UACAccountDisable == 0,
		ServicePrincipalNames: r.strs("servicePrincipalName"),
		PrimaryGroupID:        pgid,
		PwdLastSet:            r.fileTime("pwdLastSet"),
		LastLogonTimestamp:    r.fileTime("lastLogonTimestamp"),
		AccountExpires:        r.fileTime("accountExpires"),
		AllowedToDelegateTo:   r.strs("msDS-AllowedToDelegateTo"),
		AllowedToActOnBehalf:  r.raw("msDS-AllowedToActOnBehalfOfOtherIdentity"),
		KeyCredentialLinks:    r.count("msDS-KeyCredentialLink"),
		// Attributs absents du schéma avant 2012 R2 : simplement vides.
		AssignedAuthNPolicySilo: r.str("msDS-AssignedAuthNPolicySilo"),
		AssignedAuthNPolicy:     r.str("msDS-AssignedAuthNPolicy"),
		AltSecurityIdentities:   r.strs("altSecurityIdentities"),
	}
	if v, ok := r.uint32v("msDS-SupportedEncryptionTypes"); ok {
		a.SupportedEncryptionTypes = &v
	}
	if v, ok := r.uint32v("msDS-KeyVersionNumber"); ok {
		a.KeyVersionNumber = &v
	}
	return a
}

// hasClass indique si l'entrée porte la classe donnée (insensible à la casse).
func (r *attrReader) hasClass(class string) bool {
	return containsFold(r.e.GetEqualFoldAttributeValues("objectClass"), class)
}
