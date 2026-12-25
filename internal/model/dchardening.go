// internal/model/dchardening.go
//
// Durcissement des contrôleurs de domaine : valeurs de registre lues sur
// chaque DC (source rpc_dc_registry) et paramètres de sécurité des GPO
// (GptTmpl.inf : [Registry Values] et [Service General Setting], source
// smb_gpo_content).
package model

// SourceRPCDCRegistry : registre des contrôleurs de domaine lu par le service
// Registre à distance, et état du service Spouleur lu par le gestionnaire de
// services, avec l'identité de la session courante (Windows).
const SourceRPCDCRegistry = "rpc_dc_registry"

// Clés et valeurs de registre suivies (chemins relatifs à HKLM).
const (
	RegNTDSParameters = `SYSTEM\CurrentControlSet\Services\NTDS\Parameters`
	RegLsa            = `SYSTEM\CurrentControlSet\Control\Lsa`
	RegLanManServer   = `SYSTEM\CurrentControlSet\Services\LanManServer\Parameters`
	RegSpooler        = `SYSTEM\CurrentControlSet\Services\Spooler`
	ValLDAPIntegrity  = "LDAPServerIntegrity"
	ValLDAPCBT        = "LdapEnforceChannelBinding"
	ValLmCompat       = "LmCompatibilityLevel"
	ValSMBRequireSign = "RequireSecuritySignature"
	ValServiceStart   = "Start"
	// NTLM (v1.5) : MSV1_0 et Netlogon.
	RegMSV10                = `SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0`
	RegNetlogonParameters   = `SYSTEM\CurrentControlSet\Services\Netlogon\Parameters`
	ValNoLMHash             = "NoLMHash"
	ValNTLMMinClientSec     = "NTLMMinClientSec"
	ValNTLMMinServerSec     = "NTLMMinServerSec"
	ValRestrictSendingNTLM  = "RestrictSendingNTLMTraffic"
	ValAuditReceivingNTLM   = "AuditReceivingNTLMTraffic"
	ValAuditNTLMInDomain    = "AuditNTLMInDomain"
	ValRestrictNTLMInDomain = "RestrictNTLMInDomain"
	// Protection de LSA et Credential Guard (v1.5).
	RegPolicySystem      = `SOFTWARE\Policies\Microsoft\Windows\System`
	RegPolicyDeviceGuard = `SOFTWARE\Policies\Microsoft\Windows\DeviceGuard`
	RegDeviceGuard       = `SYSTEM\CurrentControlSet\Control\DeviceGuard`
	ValRunAsPPL          = "RunAsPPL"
	ValLsaCfgFlags       = "LsaCfgFlags"
	ValEnableVBS         = "EnableVirtualizationBasedSecurity"
	// Blindage Kerberos (FAST) et revendications côté KDC (v1.8) : stratégie
	// « Prise en charge du KDC pour les revendications, l'authentification
	// composée et le blindage Kerberos ». CbacAndArmorLevel : 0 non pris en
	// charge, 1 pris en charge, 2 toujours fournir les revendications,
	// 3 faire échouer les demandes d'authentification non blindées.
	RegKDCPolicy          = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\KDC\Parameters`
	ValEnableCbacAndArmor = "EnableCbacAndArmor"
	ValCbacAndArmorLevel  = "CbacAndArmorLevel"
	// Mappage fort des certificats (KB5014754, v1.8) : KDC et Schannel.
	// StrongCertificateBindingEnforcement : 0 désactivé, 1 compatibilité,
	// 2 application complète. CertificateMappingMethods : masque de méthodes
	// Schannel (0x4 = UPN, mappage faible exploité par ESC10).
	RegKdc                       = `SYSTEM\CurrentControlSet\Services\Kdc`
	ValStrongCertBinding         = "StrongCertificateBindingEnforcement"
	RegSchannel                  = `SYSTEM\CurrentControlSet\Control\SecurityProviders\Schannel`
	ValCertificateMappingMethods = "CertificateMappingMethods"
	// Version de Windows du DC : numéro de build (REG_SZ) et révision (UBR).
	RegWindowsNTCurrentVersion = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	ValCurrentBuildNumber      = "CurrentBuildNumber"
	ValUBR                     = "UBR"
	// Chiffrement SMB (v1.9). Serveur : EncryptData (chiffrement exigé sur
	// tous les partages, défaut 0) et RejectUnencryptedAccess (refus des
	// clients sans chiffrement quand il est exigé, défaut 1), écrits par
	// Set-SmbServerConfiguration ; une valeur par défaut n'est pas écrite
	// (relevé du lab, Windows Server 2022). Client : RequireEncryption,
	// stratégie « Lanman Workstation > Exiger le chiffrement » (Windows
	// Server 2025, build 26100, et ultérieurs) ou réglage local
	// (Set-SmbClientConfiguration).
	RegLanManWorkstation       = `SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters`
	RegPolicyLanManWorkstation = `SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation`
	ValSMBEncryptData          = "EncryptData"
	ValSMBRejectUnencrypted    = "RejectUnencryptedAccess"
	ValSMBRequireEncryption    = "RequireEncryption"
	// Journaux et traçabilité (v2.0-beta.3) : taille du journal Sécurité
	// (service EventLog en octets, stratégie en Ko), audit de la ligne de
	// commande des processus (4688), journalisation des blocs de script
	// PowerShell (4104) et abonnement au transfert d'événements (WEF).
	RegEventLogSecurity       = `SYSTEM\CurrentControlSet\Services\EventLog\Security`
	RegPolicyEventLogSecurity = `SOFTWARE\Policies\Microsoft\Windows\EventLog\Security`
	RegPolicyAudit            = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit`
	RegPolicyScriptBlock      = `SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`
	RegPolicySubscription     = `SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager`
	ValMaxSize                = "MaxSize"
	ValRetention              = "Retention"
	ValCmdLineAudit           = "ProcessCreationIncludeCmdLine_Enabled"
	ValScriptBlockLogging     = "EnableScriptBlockLogging"
	// SMBv1 (serveur) et WDigest (v2.2).
	RegWDigest            = `SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest`
	ValSMB1               = "SMB1"
	ValUseLogonCredential = "UseLogonCredential"
	SpoolerService        = "Spooler"
	SpoolerStateRunning   = "running"
	SpoolerStateStopped   = "stopped"
)

// DCRegistry : valeurs lues sur un contrôleur de domaine. Une valeur absente
// du registre (paramètre non configuré) vaut nil : Windows applique alors sa
// valeur par défaut.
type DCRegistry struct {
	// Host : nom DNS du DC lu ; Account : son sAMAccountName (« DC01$ »).
	Host    string `json:"host"`
	Account string `json:"account"`
	// LDAPServerIntegrity : 0 aucune signature, 1 négociée (défaut), 2 exigée.
	LDAPServerIntegrity *uint32 `json:"ldap_server_integrity,omitempty"`
	// LdapEnforceChannelBinding : 0 jamais (défaut), 1 si pris en charge, 2 toujours.
	LdapEnforceChannelBinding *uint32 `json:"ldap_enforce_channel_binding,omitempty"`
	// LmCompatibilityLevel : 0 à 5 (défaut 3) ; un DC refuse NTLMv1 au niveau 5.
	LmCompatibilityLevel *uint32 `json:"lm_compatibility_level,omitempty"`
	// RequireSecuritySignature : signature SMB exigée par le serveur (1).
	SMBRequireSignature *uint32 `json:"smb_require_signature,omitempty"`
	// Chiffrement SMB (v1.9, facultatifs) : EncryptData et
	// RejectUnencryptedAccess (serveur, LanmanServer\Parameters),
	// RequireEncryption du client SMB (réglage local et stratégie).
	SMBEncryptData             *uint32 `json:"smb_encrypt_data,omitempty"`
	SMBRejectUnencrypted       *uint32 `json:"smb_reject_unencrypted_access,omitempty"`
	SMBClientRequireEncryption *uint32 `json:"smb_client_require_encryption,omitempty"`
	SMBClientRequireEncPolicy  *uint32 `json:"smb_client_require_encryption_policy,omitempty"`
	// SpoolerStart : type de démarrage du Spouleur (2 auto, 3 manuel,
	// 4 désactivé) ; SpoolerState : running, stopped ou vide si l'état n'a
	// pas pu être lu (SpoolerError).
	SpoolerStart *uint32 `json:"spooler_start,omitempty"`
	SpoolerState string  `json:"spooler_state,omitempty"`
	SpoolerError string  `json:"spooler_error,omitempty"`
	// NTLM (v1.5, facultatifs) : NoLMHash (Lsa), NTLMMinClientSec,
	// NTLMMinServerSec, RestrictSendingNTLMTraffic, AuditReceivingNTLMTraffic
	// (Lsa\MSV1_0), AuditNTLMInDomain et RestrictNTLMInDomain
	// (Netlogon\Parameters).
	NoLMHash             *uint32 `json:"no_lm_hash,omitempty"`
	NTLMMinClientSec     *uint32 `json:"ntlm_min_client_sec,omitempty"`
	NTLMMinServerSec     *uint32 `json:"ntlm_min_server_sec,omitempty"`
	RestrictSendingNTLM  *uint32 `json:"restrict_sending_ntlm,omitempty"`
	AuditReceivingNTLM   *uint32 `json:"audit_receiving_ntlm,omitempty"`
	AuditNTLMInDomain    *uint32 `json:"audit_ntlm_in_domain,omitempty"`
	RestrictNTLMInDomain *uint32 `json:"restrict_ntlm_in_domain,omitempty"`
	// RunAsPPL (Lsa, protection de LSA) et sa valeur de stratégie
	// (Policies\Microsoft\Windows\System) ; facultatifs (v1.5).
	RunAsPPL       *uint32 `json:"run_as_ppl,omitempty"`
	RunAsPPLPolicy *uint32 `json:"run_as_ppl_policy,omitempty"`
	// KDCEnableCbacAndArmor et KDCCbacAndArmorLevel : stratégie de blindage
	// Kerberos du KDC (RegKDCPolicy) ; facultatifs (v1.8).
	KDCEnableCbacAndArmor *uint32 `json:"kdc_enable_cbac_and_armor,omitempty"`
	KDCCbacAndArmorLevel  *uint32 `json:"kdc_cbac_and_armor_level,omitempty"`
	// StrongCertificateBindingEnforcement (clé Kdc) et
	// CertificateMappingMethods (Schannel) ; facultatifs (v1.8).
	StrongCertBinding         *uint32 `json:"strong_certificate_binding_enforcement,omitempty"`
	CertificateMappingMethods *uint32 `json:"certificate_mapping_methods,omitempty"`
	// Build et UBR de Windows (« 20348 » et 4171 pour 20348.4171) ; vides si
	// illisibles (v1.8).
	BuildNumber string  `json:"build_number,omitempty"`
	UBR         *uint32 `json:"ubr,omitempty"`
	// Journaux (v2.0-beta.3, facultatifs). LogsRead : ces valeurs ont été
	// lues (faux pour un snapshot antérieur : « absent » ne veut alors rien
	// dire). SecLogMaxSize en octets (service), SecLogMaxSizePolicy en Ko
	// (stratégie, prioritaire), SecLogRetention du service (0xFFFFFFFF :
	// ne jamais écraser), CmdLineAudit, ScriptBlockLogging, et
	// EventForwarding : nombre de serveurs d'abonnement (WEF) configurés.
	LogsRead            bool    `json:"logs_read,omitempty"`
	SecLogMaxSize       *uint32 `json:"sec_log_max_size,omitempty"`
	SecLogMaxSizePolicy *uint32 `json:"sec_log_max_size_policy,omitempty"`
	SecLogRetention     *uint32 `json:"sec_log_retention,omitempty"`
	CmdLineAudit        *uint32 `json:"cmdline_audit,omitempty"`
	ScriptBlockLogging  *uint32 `json:"script_block_logging,omitempty"`
	EventForwarding     int     `json:"event_forwarding,omitempty"`
	// SMB1 (LanmanServer\Parameters) et UseLogonCredential (WDigest), v2.2.
	// LegacyRead : ces deux valeurs ont été lues (faux pour un snapshot
	// antérieur : « absent » ne veut alors rien dire).
	LegacyRead                bool    `json:"legacy_read,omitempty"`
	SMB1                      *uint32 `json:"smb1,omitempty"`
	WDigestUseLogonCredential *uint32 `json:"wdigest_use_logon_credential,omitempty"`
	// RPCFilters : filtres RPC persistants (netsh rpc filter) décodés dans
	// BFE\Parameters\Policy\Persistent\Filter, limités à ceux qui visent une
	// interface de coercition. RPCFiltersRead : clé lue ; faux (avec
	// RPCFiltersError si elle est refusée) = état des filtres inconnu (v1.8).
	RPCFilters      []RPCFilter `json:"rpc_filters,omitempty"`
	RPCFiltersRead  bool        `json:"rpc_filters_read,omitempty"`
	RPCFiltersError string      `json:"rpc_filters_error,omitempty"`
	// Error : registre illisible (les champs sont alors vides).
	Error string `json:"error,omitempty"`
}

// Actions d'un filtre RPC.
const (
	RPCFilterBlock  = "block"
	RPCFilterPermit = "permit"
)

// RegBFEFilters : filtres persistants du moteur de filtrage de base (BFE).
const RegBFEFilters = `SYSTEM\CurrentControlSet\Services\BFE\Parameters\Policy\Persistent\Filter`

// RPCFilter est un filtre RPC persistant (couche RPC_UM) décodé.
type RPCFilter struct {
	Key string `json:"key"`
	// Action : block ou permit.
	Action     string `json:"action"`
	Conditions int    `json:"conditions"`
	// UserToken : le filtre porte une condition remote_user_token (il ne vaut
	// que pour certains appelants, par exemple les Admins du domaine).
	UserToken bool `json:"user_token,omitempty"`
	// Interfaces : UUID d'interface surveillés visés par le filtre.
	Interfaces []string `json:"interfaces,omitempty"`
}

// RegistryValue est une ligne de la section [Registry Values] de GptTmpl.inf :
// « MACHINE\System\…\LDAPServerIntegrity=4,2 » (type 4 = REG_DWORD), ou une
// valeur de la partie ordinateur de Registry.pol (modèles d'administration,
// Set-GPRegistryValue), de même forme : un DWORD est écrit en décimal.
type RegistryValue struct {
	// Key : chemin complet sans le préfixe MACHINE\ (casse d'origine).
	Key   string `json:"key"`
	Type  int    `json:"type"`
	Value string `json:"value"`
	// Source : vide pour GptTmpl.inf, RegistrySourcePol pour Registry.pol,
	// RegistrySourceGPP pour les préférences de registre.
	Source string `json:"source,omitempty"`
	// Filtered : préférence soumise à un ciblage (Item-level targeting) que
	// Rempart n'évalue pas ; elle n'est pas retenue comme valeur appliquée.
	Filtered bool `json:"filtered,omitempty"`
}

// Origines d'une valeur de registre de GPO.
const (
	// RegistrySourcePol : valeur lue dans Machine/Registry.pol.
	RegistrySourcePol = "registry.pol"
	// RegistrySourceGPP : préférence Machine/Preferences/Registry/Registry.xml.
	RegistrySourceGPP = "gpp"
)

// ServiceSetting est une ligne de la section [Service General Setting] :
// « "Spooler",4,"" » (2 automatique, 3 manuel, 4 désactivé).
type ServiceSetting struct {
	Name  string `json:"name"`
	Start int    `json:"start"`
}
