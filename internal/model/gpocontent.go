// internal/model/gpocontent.go
//
// Contenu des GPO lu dans SYSVOL (source smb_gpo_content). Tout utilisateur
// authentifié du domaine lit SYSVOL : un secret qui s'y trouve est un secret
// partagé avec tout le domaine. Le snapshot ne conserve jamais le secret
// lui-même, seulement l'endroit où il se trouve et le compte concerné.
package model

// SourceSMBGPOContent : fichiers de paramètres des GPO lus dans SYSVOL (et
// scripts du partage NETLOGON).
const SourceSMBGPOContent = "smb_gpo_content"

// GPOContent résume ce qui a été trouvé dans les fichiers d'une GPO.
type GPOContent struct {
	// Files : fichiers de paramètres lus (préférences, scripts, modèles de sécurité).
	Files int `json:"files"`
	// Passwords : mots de passe des préférences de stratégie de groupe
	// (attribut cpassword, chiffré avec une clé AES publiée par Microsoft).
	Passwords []GPPPassword `json:"passwords,omitempty"`
	// Scripts : scripts analysés (Machine/Scripts, User/Scripts, y compris
	// scripts.ini et psscripts.ini) ; Secrets : identifiants qui y sont écrits.
	Scripts int            `json:"scripts,omitempty"`
	Secrets []ScriptSecret `json:"secrets,omitempty"`
	// SecurityTemplate : GptTmpl.inf de la partie ordinateur lu ;
	// UserRights : sa section [Privilege Rights] (droits d'utilisateur).
	SecurityTemplate bool        `json:"security_template,omitempty"`
	UserRights       []UserRight `json:"user_rights,omitempty"`
	// RestrictedGroups : section [Group Membership] du même fichier (groupes
	// restreints) ; LocalGroups : groupes locaux des préférences de la partie
	// ordinateur (Machine/Preferences/Groups/Groups.xml).
	RestrictedGroups []RestrictedGroup `json:"restricted_groups,omitempty"`
	LocalGroups      []LocalGroupPref  `json:"local_groups,omitempty"`
	// RegistryValues et Services : sections [Registry Values] et
	// [Service General Setting] du modèle de sécurité (options de sécurité,
	// type de démarrage des services).
	// S'y ajoutent les préférences de registre (Source gpp) et Registry.pol
	// (Source registry.pol), dans l'ordre où elles l'emportent : préférences,
	// modèle de sécurité, Registry.pol ; PolicyFile : Machine/Registry.pol lu.
	RegistryValues []RegistryValue  `json:"registry_values,omitempty"`
	Services       []ServiceSetting `json:"services,omitempty"`
	PolicyFile     bool             `json:"policy_file,omitempty"`
	// KerberosPolicy : section [Kerberos Policy] du modèle de sécurité
	// (v1.8). Elle ne s'applique que depuis une GPO liée à la racine du
	// domaine. Nil si la section est absente.
	KerberosPolicy *KerberosPolicy `json:"kerberos_policy,omitempty"`
	// AuditPolicy : stratégie d'audit avancée de la partie ordinateur
	// (Machine/Microsoft/Windows NT/Audit/audit.csv, v1.8) ; AuditFile : le
	// fichier existe (même vide).
	AuditPolicy []AuditSetting `json:"audit_policy,omitempty"`
	AuditFile   bool           `json:"audit_file,omitempty"`
	// LegacyAudit : stratégie d'audit de base (section [Event Audit] du
	// modèle de sécurité, v1.9), par catégorie en minuscules
	// (« auditlogonevents ») ; valeur : combinaison de AuditSuccess et
	// AuditFailure. Nil si la section est absente.
	LegacyAudit map[string]int `json:"legacy_audit,omitempty"`
	// Truncated : une limite (nombre ou taille de fichiers) a été atteinte.
	Truncated bool `json:"truncated,omitempty"`
	// Error : lecture impossible ou partielle de la GPO.
	Error string `json:"error,omitempty"`
}

// ScriptShare : scripts du partage NETLOGON du DC interrogé (scripts
// d'ouverture de session de l'attribut scriptPath, outils déposés…).
type ScriptShare struct {
	Path      string         `json:"path"`              // chemin UNC lu
	Scripts   int            `json:"scripts"`           // scripts analysés
	Secrets   []ScriptSecret `json:"secrets,omitempty"` // identifiants relevés
	Truncated bool           `json:"truncated,omitempty"`
	Error     string         `json:"error,omitempty"`
}

// ScriptSecret est un identifiant écrit en clair dans un script. Le secret
// est masqué (********) dans l'extrait : il n'est jamais conservé.
type ScriptSecret struct {
	// File : chemin relatif au dossier de la GPO ou au partage NETLOGON.
	File string `json:"file"`
	Line int    `json:"line"`
	// Kind : forme reconnue (net-use, net-user, securestring, password-param,
	// assignment, set-variable, connection-string, psexec, cmdkey, schtasks,
	// mapnetworkdrive).
	Kind string `json:"kind"`
	// UserName : compte associé quand la ligne le nomme (/user:, -u, /ru…).
	UserName string `json:"user_name,omitempty"`
	// Excerpt : la ligne, secret masqué, tronquée à 160 caractères.
	Excerpt string `json:"excerpt"`
}

// GPPPassword est un élément de préférence qui porte un cpassword non vide.
// La valeur déchiffrée n'est jamais conservée.
type GPPPassword struct {
	// File : chemin relatif au dossier de la GPO (séparateur « / »),
	// par exemple Machine/Preferences/Groups/Groups.xml.
	File string `json:"file"`
	// Part : « machine » ou « user » (partie de la GPO).
	Part string `json:"part"`
	// Kind : type de préférence (Groups, Services, ScheduledTasks,
	// DataSources, Drives, Printers…), élément racine du fichier.
	Kind string `json:"kind"`
	// Element : élément XML de l'élément de préférence (User, NTService, Task…).
	Element string `json:"element"`
	// Item : nom de l'élément de préférence (attribut name).
	Item string `json:"item,omitempty"`
	// UserName : compte dont le mot de passe est stocké (userName,
	// accountName, runAs ou username selon le type).
	UserName string `json:"user_name,omitempty"`
	// Action : C (créer), R (remplacer), U (mettre à jour), D (supprimer).
	Action string `json:"action,omitempty"`
	// Changed : date de dernière modification de l'élément (attribut changed).
	Changed string `json:"changed,omitempty"`
	// Disabled : élément désactivé dans la GPO (il reste lisible dans SYSVOL).
	Disabled bool `json:"disabled,omitempty"`
	// Decryptable : le cpassword se déchiffre avec la clé publiée ; faux si la
	// valeur est corrompue (elle reste signalée : elle n'a rien à faire là).
	Decryptable bool `json:"decryptable"`
}

// UserRight est une ligne de la section [Privilege Rights] de GptTmpl.inf :
// un droit d'utilisateur (SeDebugPrivilege, SeServiceLogonRight…) et les
// principaux à qui la GPO l'accorde, tels qu'écrits (« *S-1-5-32-544 » pour un
// SID, sinon un nom, éventuellement « DOMAINE\nom »). Une liste vide retire le
// droit à tout le monde.
type UserRight struct {
	Right    string   `json:"right"`
	Trustees []string `json:"trustees"`
}

// RestrictedGroup regroupe les lignes « <groupe>__Members » et
// « <groupe>__Memberof » de la section [Group Membership] de GptTmpl.inf pour
// un même groupe. Group est écrit comme dans le fichier : « *S-1-5-32-544 »
// pour un SID, sinon un nom (« Administrators », « CORP\GG-ADM-T1 »).
//
// Members (si MembersSet) remplace la liste des membres du groupe sur les
// ordinateurs atteints : tout membre absent de la liste est retiré, une liste
// vide vide le groupe. MemberOf ajoute le groupe aux groupes listés sans
// retirer leurs autres membres.
type RestrictedGroup struct {
	Group      string   `json:"group"`
	Members    []string `json:"members,omitempty"`
	MembersSet bool     `json:"members_set,omitempty"`
	MemberOf   []string `json:"member_of,omitempty"`
}

// LocalGroupPref est un élément « Groupe local » des préférences de stratégie
// de groupe (partie ordinateur).
type LocalGroupPref struct {
	File string `json:"file"`
	// Name : nom affiché de l'élément ; GroupName et GroupSID : groupe visé
	// (« Administrators (built-in) », S-1-5-32-544).
	Name      string `json:"name,omitempty"`
	GroupName string `json:"group_name,omitempty"`
	GroupSID  string `json:"group_sid,omitempty"`
	// Action : C (créer), R (remplacer), U (mettre à jour), D (supprimer).
	Action string `json:"action,omitempty"`
	// DeleteAllUsers, DeleteAllGroups : membres existants retirés avant ajout.
	DeleteAllUsers  bool `json:"delete_all_users,omitempty"`
	DeleteAllGroups bool `json:"delete_all_groups,omitempty"`
	// Disabled : élément désactivé (non appliqué) ; Filtered : ciblage au
	// niveau de l'élément (Filters) : la portée réelle peut être plus étroite.
	Disabled bool               `json:"disabled,omitempty"`
	Filtered bool               `json:"filtered,omitempty"`
	Members  []LocalGroupMember `json:"members,omitempty"`
}

// LocalGroupMember est un membre ajouté (ADD) ou retiré (REMOVE) par une
// préférence de groupe local. SID est vide si la console ne l'a pas résolu.
type LocalGroupMember struct {
	Name   string `json:"name,omitempty"`
	SID    string `json:"sid,omitempty"`
	Action string `json:"action"`
}

// KerberosPolicy : paramètres de la stratégie Kerberos du domaine définis par
// une GPO. Un champ nil n'est pas défini par cette GPO ; 0 signifie « illimité ».
type KerberosPolicy struct {
	// MaxTicketAge : durée de vie maximale du ticket utilisateur (TGT), en heures.
	MaxTicketAge *int `json:"max_ticket_age_hours,omitempty"`
	// MaxRenewAge : durée maximale de renouvellement du TGT, en jours.
	MaxRenewAge *int `json:"max_renew_age_days,omitempty"`
	// MaxServiceAge : durée de vie maximale du ticket de service, en minutes.
	MaxServiceAge *int `json:"max_service_age_minutes,omitempty"`
	// MaxClockSkew : tolérance de synchronisation des horloges, en minutes.
	MaxClockSkew *int `json:"max_clock_skew_minutes,omitempty"`
}

// Bits d'un paramètre d'audit avancé (colonne « Setting Value » d'audit.csv).
const (
	AuditSuccess = 1
	AuditFailure = 2
)

// AuditSetting est une sous-catégorie d'audit avancé définie par une GPO.
type AuditSetting struct {
	// GUID : identifiant de la sous-catégorie, en minuscules sans accolades
	// (indépendant de la langue du système).
	GUID string `json:"guid"`
	Name string `json:"name,omitempty"`
	// Value : combinaison de AuditSuccess et AuditFailure (0 : pas d'audit).
	Value int `json:"value"`
}
