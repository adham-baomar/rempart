package sysvol

import "testing"

func TestParseAuditCSV(t *testing.T) {
	text := "\ufeffMachine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\r\n" +
		",System,Audit Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Success and Failure,,3\r\n" +
		",System,Audit Directory Service Changes,{0CCE923C-69AE-11D9-BED3-505054503030},Success,,1\r\n" +
		",System,Audit Process Creation,{0CCE922B-69AE-11D9-BED3-505054503030},No Auditing,,0\r\n" +
		",User:S-1-5-32-544,Audit Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Failure,,2\r\n" +
		",System,Audit Bogus,{pas-un-guid},Success,,1\r\n" +
		",System,Audit Bad,{0CCE9216-69AE-11D9-BED3-505054503030},Success,,9\r\n"
	got := parseAuditCSV(text)
	if len(got) != 3 {
		t.Fatalf("%+v", got)
	}
	if got[0].GUID != "0cce9215-69ae-11d9-bed3-505054503030" || got[0].Value != 3 || got[1].Value != 1 || got[2].Value != 0 {
		t.Errorf("%+v", got)
	}
	// Système en français : cible, en-têtes et noms localisés (relevé réel).
	fr := "Nom d’ordinateur,Cible de stratégie,Sous-catégorie,GUID de sous-catégorie,Paramètre d’inclusion,Paramètre d’exclusion,Valeur de paramètre\r\n" +
		",Système,Auditer l’ouverture de session,{0cce9215-69ae-11d9-bed3-505054503030},Succès et échec,,3\r\n" +
		",Système,Auditer la fermeture de session,{0cce9216-69ae-11d9-bed3-505054503030},Succès,,1\r\n"
	if g := parseAuditCSV(fr); len(g) != 2 || g[0].Value != 3 || g[1].GUID != "0cce9216-69ae-11d9-bed3-505054503030" {
		t.Errorf("fichier français : %+v", g)
	}
	if len(parseAuditCSV("")) != 0 {
		t.Error("fichier vide")
	}
}
