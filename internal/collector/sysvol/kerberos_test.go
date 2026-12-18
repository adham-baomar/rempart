// internal/collector/sysvol/kerberos_test.go

package sysvol

import "testing"

func TestParseKerberosPolicy(t *testing.T) {
	text := "[Unicode]\r\nUnicode=yes\r\n[Kerberos Policy]\r\nMaxTicketAge = 4\r\nMaxRenewAge = 0\r\n" +
		"MaxServiceAge = 600\r\nMaxClockSkew = 5\r\nTicketValidateClient = 1\r\nMaxTicketAge = x\r\n[Version]\r\nsignature=\"$CHICAGO$\"\r\n"
	kp := parseKerberosPolicy(text)
	if kp == nil || kp.MaxTicketAge == nil || *kp.MaxTicketAge != 4 || kp.MaxRenewAge == nil || *kp.MaxRenewAge != 0 ||
		*kp.MaxServiceAge != 600 || *kp.MaxClockSkew != 5 {
		t.Fatalf("%+v", kp)
	}
	if parseKerberosPolicy("[Kerberos Policy]\r\nTicketValidateClient = 1\r\n") != nil {
		t.Error("section sans durée : nil attendu")
	}
	if parseKerberosPolicy("[System Access]\r\nMinimumPasswordLength = 14\r\n") != nil {
		t.Error("section absente : nil attendu")
	}
}

func TestTrackedKDCPolicyKeys(t *testing.T) {
	for _, k := range []string{
		`SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\KDC\Parameters`,
		`Software\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters`,
	} {
		if !trackedPolicyKey(k) {
			t.Errorf("%s non suivie", k)
		}
	}
	if trackedPolicyKey(`SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`) {
		t.Error("clé parente suivie à tort")
	}
}

func TestParseEventAudit(t *testing.T) {
	text := "[Unicode]\r\nUnicode=yes\r\n[Event Audit]\r\nAuditSystemEvents = 0\r\nAuditLogonEvents = 3\r\n" +
		"AuditAccountManage=1\r\nAuditBogus = 3\r\nAuditDSAccess = 7\r\nAuditPolicyChange = x\r\n[Version]\r\n"
	got := parseEventAudit(text)
	if len(got) != 3 || got["auditsystemevents"] != 0 || got["auditlogonevents"] != 3 || got["auditaccountmanage"] != 1 {
		t.Fatalf("%v", got)
	}
	if parseEventAudit("[System Access]\r\nMinimumPasswordLength = 14\r\n") != nil {
		t.Error("section absente : nil attendu")
	}
}
