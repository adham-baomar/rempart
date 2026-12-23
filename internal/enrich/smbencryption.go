// internal/enrich/smbencryption.go
//
// Chiffrement SMB des contrôleurs de domaine (v1.9).
//
// Serveur : Set-SmbServerConfiguration écrit EncryptData (et
// RejectUnencryptedAccess) dans LanmanServer\Parameters ; une valeur restée
// au défaut n'est pas écrite (vérifié sur le lab : EncryptData n'apparaît
// qu'après une première modification). Défauts : EncryptData 0 (chiffrement
// non exigé), RejectUnencryptedAccess 1 (un client sans SMB 3 est refusé
// quand le chiffrement est exigé). Le chiffrement n'est exigé pour tous les
// clients que si EncryptData = 1 et RejectUnencryptedAccess ≠ 0. Aucun modèle
// d'administration ne règle EncryptData : seule une préférence de registre
// (GPP) peut le pousser, d'où l'ordre registre > GPO > défaut habituel.
//
// Le chiffrement activé partage par partage (Set-SmbShare -EncryptData) n'est
// pas évalué : il ne protège que les partages choisis.
//
// Client : la stratégie « Réseau > Station de travail LanMan > Exiger le
// chiffrement » (SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation\
// RequireEncryption, Windows 11 24H2 et Windows Server 2025) l'emporte sur le
// réglage local (LanmanWorkstation\Parameters\RequireEncryption, écrit par
// Set-SmbClientConfiguration). Le réglage n'existe pas avant le build 26100 :
// le DC est alors marqué « non pris en charge » et n'est pas relevé.
package enrich

import (
	"fmt"

	"github.com/adham-baomar/rempart/internal/model"
)

const (
	defaultSMBEncryptData     = 0
	defaultSMBRejectUnencrypt = 1
	defaultSMBClientEncrypt   = 0
	// smbClientEncryptionMinBuild : Windows Server 2025 / Windows 11 24H2.
	smbClientEncryptionMinBuild = 26100
)

// applySMBEncryption renseigne le chiffrement SMB (serveur et client) d'un DC.
// h.WindowsBuild doit déjà être connu (applyCertMapping).
func applySMBEncryption(h *DCHardening, reg *model.DCRegistry, gpos []appliedGPO) {
	enc := resolveSetting(reg, func(r *model.DCRegistry) *uint32 { return r.SMBEncryptData }, gpos,
		registryValue(model.RegLanManServer, model.ValSMBEncryptData), lower, defaultSMBEncryptData)
	// RejectUnencryptedAccess : 0 est la valeur la moins sûre.
	rej := resolveSetting(reg, func(r *model.DCRegistry) *uint32 { return r.SMBRejectUnencrypted }, gpos,
		registryValue(model.RegLanManServer, model.ValSMBRejectUnencrypted), lower, defaultSMBRejectUnencrypt)
	h.SMBEncryptData, h.SMBRejectUnencrypted = enc.value, rej.value
	h.SMBEncryptionRequired = enc.value == 1 && rej.value != 0
	h.SMBEncryptionOrigin = enc.origin
	switch {
	case h.SMBEncryptionRequired:
		h.SMBEncryptionLabel = "chiffrement exigé pour tous les partages, clients sans chiffrement refusés"
	case enc.value == 1:
		h.SMBEncryptionLabel = fmt.Sprintf("chiffrement exigé mais clients sans chiffrement acceptés (RejectUnencryptedAccess = 0, source : %s)", rej.origin)
	default:
		h.SMBEncryptionLabel = fmt.Sprintf("chiffrement non exigé (EncryptData = %d)", enc.value)
	}

	h.SMBClientEncryptionSupported = h.WindowsBuild >= smbClientEncryptionMinBuild
	if !h.SMBClientEncryptionSupported {
		if h.WindowsBuild > 0 {
			h.SMBClientEncryptionOrigin = fmt.Sprintf("non pris en charge (build %d, Windows Server 2025 requis)", h.WindowsBuild)
		} else {
			h.SMBClientEncryptionOrigin = "non évalué (version de Windows inconnue)"
		}
		return
	}
	// La stratégie l'emporte sur le réglage local.
	pol := resolveSetting(reg, func(r *model.DCRegistry) *uint32 { return r.SMBClientRequireEncPolicy }, gpos,
		registryValue(model.RegPolicyLanManWorkstation, model.ValSMBRequireEncryption), lower, defaultSMBClientEncrypt)
	switch {
	case reg != nil && reg.Error == "" && reg.SMBClientRequireEncPolicy != nil:
		h.SMBClientEncryptionRequired, h.SMBClientEncryptionOrigin = pol.value == 1, "stratégie lue dans le registre du DC"
	case reg != nil && reg.Error == "" && reg.SMBClientRequireEncryption != nil:
		h.SMBClientEncryptionRequired = *reg.SMBClientRequireEncryption == 1
		h.SMBClientEncryptionOrigin = "registre du DC (réglage local)"
	default:
		h.SMBClientEncryptionRequired, h.SMBClientEncryptionOrigin = pol.value == 1, pol.origin
	}
}
