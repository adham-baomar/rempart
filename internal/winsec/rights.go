// internal/winsec/rights.go
//
// GUID de schéma et de droits étendus utilisés par les règles d'audit. Ce sont
// les valeurs fixes du schéma de base Active Directory (rightsGuid des objets
// controlAccessRight, schemaIDGUID des attributs et classes), identiques dans
// toutes les forêts. Sources : [MS-ADTS] §5.1.3.2.1 (droits étendus) et la
// référence du schéma AD (learn.microsoft.com/windows/win32/adschema).
//
// Les attributs ajoutés par une extension de schéma (ancien LAPS ms-Mcs-AdmPwd,
// par exemple) ont un GUID propre à chaque forêt : ils ne figurent pas ici et
// seront lus dans le schéma lors de la collecte.
package winsec

// Droits étendus (masque ControlAccess, ObjectType = rightsGuid).
var (
	// DCSync : les deux premiers suffisent à extraire les secrets du domaine.
	RightDSReplicationGetChanges              = MustParseGUID("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2")
	RightDSReplicationGetChangesAll           = MustParseGUID("1131f6ad-9c07-11d1-f79f-00c04fc2dcd2")
	RightDSReplicationGetChangesInFilteredSet = MustParseGUID("89e95b76-444d-4c62-991a-0facbeda640c")

	RightUserForceChangePassword = MustParseGUID("00299570-246d-11d0-a768-00aa006e0529") // réinitialiser le mot de passe
	RightUserChangePassword      = MustParseGUID("ab721a53-1e2f-11d0-9819-00aa0040529b") // changer en connaissant l'ancien

	// AD CS : inscription sur un modèle de certificat ou une autorité.
	RightCertificateEnrollment     = MustParseGUID("0e10c968-78fb-11d2-90d4-00c04f79dc55")
	RightCertificateAutoEnrollment = MustParseGUID("a05b8cc2-17bc-4802-a710-e7c15ab866a2")
)

// Écritures validées (masque Self, ObjectType = rightsGuid).
var (
	ValidatedWriteSelfMembership = MustParseGUID("bf9679c0-0de6-11d0-a285-00aa003049e2") // s'ajouter à un groupe
	ValidatedWriteSPN            = MustParseGUID("f3a64788-5306-11d1-a9c5-0000f80367c1")
	ValidatedWriteDNSHostName    = MustParseGUID("72e39547-7b18-11d1-adef-00c04fd8d5cd")
)

// Attributs sensibles (masque WriteProperty, ObjectType = schemaIDGUID).
var (
	AttrMember                      = MustParseGUID("bf9679c0-0de6-11d0-a285-00aa003049e2") // même GUID que Self-Membership
	AttrServicePrincipalName        = MustParseGUID("f3a64788-5306-11d1-a9c5-0000f80367c1") // même GUID que Validated-SPN
	AttrKeyCredentialLink           = MustParseGUID("5b47d60f-6090-40b2-9f37-2a4de88f3063") // Shadow Credentials
	AttrAllowedToActOnBehalfOfOther = MustParseGUID("3f78c3e5-f79a-46bd-a0b8-9d18116ddc79") // RBCD
	AttrAllowedToDelegateTo         = MustParseGUID("800d94d7-b7a1-42a1-b14d-7cae1423d07f") // délégation contrainte
	AttrGPLink                      = MustParseGUID("f30e3bbe-9ff0-11d1-b603-0000f80367c1") // liens de GPO d'une UO ou du domaine
	AttrUserAccountControl          = MustParseGUID("bf967a68-0de6-11d0-a285-00aa003049e2")
	// msDS-GroupMSAMembership : qui peut récupérer le mot de passe d'un gMSA
	// ou d'un dMSA. L'écrire revient à s'autoriser soi-même.
	AttrGroupMSAMembership = MustParseGUID("888eedd6-ce04-df40-b462-b8a50e41ba38")
)

// Classes (ObjectType d'un CreateChild, InheritedObjectType d'une ACE héritable).
var (
	ClassUser     = MustParseGUID("bf967aba-0de6-11d0-a285-00aa003049e2")
	ClassComputer = MustParseGUID("bf967a86-0de6-11d0-a285-00aa003049e2")
	ClassGroup    = MustParseGUID("bf967a9c-0de6-11d0-a285-00aa003049e2")
)

// knownGUIDNames sert à l'affichage. Les GUID partagés par un attribut et une
// écriture validée portent les deux noms.
var knownGUIDNames = map[GUID]string{
	RightDSReplicationGetChanges:              "DS-Replication-Get-Changes",
	RightDSReplicationGetChangesAll:           "DS-Replication-Get-Changes-All",
	RightDSReplicationGetChangesInFilteredSet: "DS-Replication-Get-Changes-In-Filtered-Set",
	RightUserForceChangePassword:              "User-Force-Change-Password",
	RightUserChangePassword:                   "User-Change-Password",
	RightCertificateEnrollment:                "Certificate-Enrollment",
	RightCertificateAutoEnrollment:            "Certificate-AutoEnrollment",
	ValidatedWriteSelfMembership:              "member / Self-Membership",
	ValidatedWriteSPN:                         "servicePrincipalName / Validated-SPN",
	ValidatedWriteDNSHostName:                 "Validated-DNS-Host-Name",
	AttrKeyCredentialLink:                     "msDS-KeyCredentialLink",
	AttrAllowedToActOnBehalfOfOther:           "msDS-AllowedToActOnBehalfOfOtherIdentity",
	AttrAllowedToDelegateTo:                   "msDS-AllowedToDelegateTo",
	AttrGPLink:                                "gPLink",
	AttrUserAccountControl:                    "userAccountControl",
	AttrGroupMSAMembership:                    "msDS-GroupMSAMembership",
	ClassUser:                                 "user",
	ClassComputer:                             "computer",
	ClassGroup:                                "group",
}

// GUIDName renvoie le nom connu d'un GUID de schéma ou de droit, ou "" s'il
// n'est pas dans la table intégrée.
func GUIDName(g GUID) string { return knownGUIDNames[g] }
