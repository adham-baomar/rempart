// internal/model/gpocontent.go
//
// Contenu des GPO lu dans SYSVOL (source smb_gpo_content). Tout utilisateur
// authentifié du domaine lit SYSVOL : un secret qui s'y trouve est un secret
// partagé avec tout le domaine. Le snapshot ne conserve jamais le secret
// lui-même, seulement l'endroit où il se trouve et le compte concerné.
package model

// SourceSMBGPOContent : fichiers de paramètres des GPO lus dans SYSVOL.
const SourceSMBGPOContent = "smb_gpo_content"

// GPOContent résume ce qui a été trouvé dans les fichiers d'une GPO.
type GPOContent struct {
	// Files : fichiers de paramètres lus (préférences, scripts, modèles de sécurité).
	Files int `json:"files"`
	// Passwords : mots de passe des préférences de stratégie de groupe
	// (attribut cpassword, chiffré avec une clé AES publiée par Microsoft).
	Passwords []GPPPassword `json:"passwords,omitempty"`
	// Truncated : une limite (nombre ou taille de fichiers) a été atteinte.
	Truncated bool `json:"truncated,omitempty"`
	// Error : lecture impossible ou partielle de la GPO.
	Error string `json:"error,omitempty"`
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
