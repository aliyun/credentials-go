package credentials

import (
	"net/http"
	"testing"

	"github.com/alibabacloud-go/tea/tea"
	"github.com/stretchr/testify/require"
)

func TestAssumeRoleChain(t *testing.T) {
	original := hookDo
	defer func() { hookDo = original }()
	calls := 0
	hookDo = func(_ func(*http.Request) (*http.Response, error)) func(*http.Request) (*http.Response, error) {
		return func(req *http.Request) (*http.Response, error) {
			require.Equal(t, "AssumeRole", req.URL.Query().Get("Action"))
			if calls == 0 {
				require.Empty(t, req.URL.Query().Get("SecurityToken"))
			} else {
				require.Equal(t, "session-token", req.URL.Query().Get("SecurityToken"))
			}
			calls++
			return mockResponse(200, `{"Credentials":{"AccessKeyId":"session","AccessKeySecret":"secret","SecurityToken":"session-token","Expiration":"2099-01-01T00:00:00Z"}}`, nil)
		}
	}

	id, secret, token := "fixture", "fixture", ""
	for _, role := range []string{"first", "second"} {
		cred := newRAMRoleArnl(id, secret, token, "acs:ram::123:role/"+role, "test", "", 3600, "", nil)
		session, err := cred.GetCredential()
		require.NoError(t, err)
		id, secret, token = tea.StringValue(session.AccessKeyId), tea.StringValue(session.AccessKeySecret), tea.StringValue(session.SecurityToken)
	}
	require.Equal(t, 2, calls)
}
