package credentials

import (
	"testing"

	"github.com/alibabacloud-go/tea/tea"
)

func TestLegacyCredentialTypesReportPath(t *testing.T) {
	cases := []struct {
		name string
		path *string
		want string
	}{
		{"bearer", newBearerTokenCredential("token").GetCredentialPath(), "p,b"},
		{"ecs role", (&ECSRAMRoleCredentialsProvider{}).GetCredentialPath(), "i,f,t"},
		{"ram role without token", (&RAMRoleArnCredentialsProvider{}).GetCredentialPath(), "p,a,r,t"},
		{"ram role with token", (&RAMRoleArnCredentialsProvider{SecurityToken: "token"}).GetCredentialPath(), "p,t,r,t"},
		{"rsa file", newRsaKeyPairCredential("private", "public", 3600, nil).GetCredentialPath(), "k,q,a"},
		{"rsa", (&RsaKeyPairCredentialsProvider{}).GetCredentialPath(), "p,q,a"},
		{"uri", (&URLCredentialsProvider{}).GetCredentialPath(), "h,t"},
	}
	for _, c := range cases {
		if got := tea.StringValue(c.path); got != c.want {
			t.Fatalf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestCredentialModelSetCredentialPath(t *testing.T) {
	model := &CredentialModel{}
	if got := tea.StringValue(model.SetCredentialPath("e,a,r,t").CredentialPath); got != "e,a,r,t" {
		t.Fatalf("got %q", got)
	}
}
