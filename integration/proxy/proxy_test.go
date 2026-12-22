package proxy

import (
	"io/ioutil"
	"os"
	"strings"
	"testing"

	"github.com/alibabacloud-go/tea/tea"
	"github.com/aliyun/credentials-go/credentials"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRAMRoleARNWithInvalidProxy(t *testing.T) {
	config := &credentials.Config{
		Type:                  tea.String("ram_role_arn"),
		AccessKeyId:           tea.String("akid"),
		AccessKeySecret:       tea.String("aksecret"),
		RoleArn:               tea.String("rolearn"),
		RoleSessionName:       tea.String("rolesessionname"),
		RoleSessionExpiration: tea.Int(3600),
		Proxy:                 tea.String("https://localhost:3600/"),
	}
	cred, err := credentials.NewCredential(config)
	assert.Nil(t, err)
	_, err = cred.GetCredential()
	assert.NotNil(t, err)
	assert.Contains(t, err.Error(), "proxyconnect tcp: dial tcp")
	assert.Contains(t, err.Error(), ":3600")
	assert.True(t, strings.Contains(err.Error(), "connection refused") || strings.Contains(err.Error(), "No connection could be made"))
}

func TestOIDCWithInvalidProxy(t *testing.T) {
	token, err := ioutil.TempFile("", "oidc-proxy-*")
	require.NoError(t, err)
	defer os.Remove(token.Name())
	_, err = token.WriteString("fixture")
	require.NoError(t, token.Close())
	require.NoError(t, err)
	config := &credentials.Config{
		Type:              tea.String("oidc_role_arn"),
		RoleArn:           tea.String("acs:ram::123:role/test"),
		OIDCProviderArn:   tea.String("acs:ram::123:oidc-provider/test"),
		OIDCTokenFilePath: tea.String(token.Name()),
		RoleSessionName:   tea.String("credentials-go-test"),
		Proxy:             tea.String("https://localhost:3600/"),
	}
	cred, err := credentials.NewCredential(config)
	assert.Nil(t, err)
	_, err = cred.GetCredential()
	assert.NotNil(t, err)
	assert.Contains(t, err.Error(), "proxyconnect tcp: dial tcp")
	assert.Contains(t, err.Error(), ":3600")
	assert.True(t, strings.Contains(err.Error(), "connection refused") || strings.Contains(err.Error(), "No connection could be made"))
}
