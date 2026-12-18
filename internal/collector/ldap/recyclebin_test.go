package ldap

import (
	"testing"

	goldap "github.com/go-ldap/ldap/v3"
)

func TestRecycleBinFromEntry(t *testing.T) {
	on := goldap.NewEntry("CN=Recycle Bin Feature,CN=Optional Features", map[string][]string{
		"msDS-EnabledFeatureBL":              {"CN=NTDS Settings,CN=DC01,CN=Servers,CN=Site,CN=Sites,CN=Configuration,DC=corp,DC=test"},
		"msDS-RequiredForestBehaviorVersion": {"4"},
	})
	if st := recycleBinFromEntry(on); !st.Present || !st.Enabled || len(st.Scopes) != 1 || st.FunctionalLevelRequired != 4 {
		t.Errorf("activée : %+v", st)
	}
	off := goldap.NewEntry("CN=Recycle Bin Feature,CN=Optional Features", map[string][]string{})
	if st := recycleBinFromEntry(off); !st.Present || st.Enabled {
		t.Errorf("désactivée : %+v", st)
	}
}
