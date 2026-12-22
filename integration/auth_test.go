package integeration

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/alibabacloud-go/tea/tea"
	"github.com/aliyun/credentials-go/credentials"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOIDCAndAssumeRole(t *testing.T) {
	requireOIDCIntegration(t)

	config := &credentials.Config{
		Type:              tea.String("oidc_role_arn"),
		RoleArn:           tea.String(os.Getenv("ALIBABA_CLOUD_ROLE_ARN")),
		OIDCProviderArn:   tea.String(os.Getenv("ALIBABA_CLOUD_OIDC_PROVIDER_ARN")),
		OIDCTokenFilePath: tea.String(os.Getenv("ALIBABA_CLOUD_OIDC_TOKEN_FILE")),
		RoleSessionName:   tea.String(os.Getenv("ALIBABA_CLOUD_ROLE_SESSION_NAME")),
	}
	cred, err := credentials.NewCredential(config)
	require.NoError(t, err)
	require.NotNil(t, cred)
	c, err := cred.GetCredential()
	require.NoError(t, err)
	require.NotNil(t, c)
	require.NotEmpty(t, tea.StringValue(c.AccessKeyId))
	require.NotEmpty(t, tea.StringValue(c.AccessKeySecret))
	require.NotEmpty(t, tea.StringValue(c.SecurityToken))
	require.Equal(t, "oidc_role_arn", *c.Type)
	require.Equal(t, "oidc_role_arn", *c.ProviderName)

	target := os.Getenv("SDK_CI_TARGET_ROLE_ARN")
	require.NotEmpty(t, target)
	require.NotEqual(t, os.Getenv("ALIBABA_CLOUD_ROLE_ARN"), target)
	chained, err := credentials.NewCredential(&credentials.Config{
		Type:                  tea.String("ram_role_arn"),
		AccessKeyId:           c.AccessKeyId,
		AccessKeySecret:       c.AccessKeySecret,
		SecurityToken:         c.SecurityToken,
		RoleArn:               tea.String(target),
		RoleSessionName:       tea.String(os.Getenv("ALIBABA_CLOUD_ROLE_SESSION_NAME") + "-chain"),
		RoleSessionExpiration: tea.Int(900),
		ExternalId:            tea.String("for-test"),
	})
	require.NoError(t, err)
	session, err := chained.GetCredential()
	require.NoError(t, err)
	require.NotNil(t, session)
	require.Equal(t, "ram_role_arn", tea.StringValue(session.Type))
	require.NotEmpty(t, tea.StringValue(session.AccessKeyId))
	require.NotEmpty(t, tea.StringValue(session.AccessKeySecret))
	require.NotEmpty(t, tea.StringValue(session.SecurityToken))
	// Never include session material in assertion messages.
	require.True(t, tea.StringValue(session.AccessKeyId) != tea.StringValue(c.AccessKeyId))
	require.True(t, tea.StringValue(session.SecurityToken) != tea.StringValue(c.SecurityToken))
}

func TestDefaultProvider(t *testing.T) {
	requireOIDCIntegration(t)

	restoreEnv := setEnvForTest(map[string]string{
		"ALIBABA_CLOUD_ACCESS_KEY_ID":         "",
		"ALIBABA_CLOUD_ACCESS_KEY_SECRET":     "",
		"ALIBABA_CLOUD_SECURITY_TOKEN":        "",
		"ALIBABA_CLOUD_CLI_PROFILE_DISABLED":  "true",
		"ALIBABA_CLOUD_CONFIG_FILE":           filepath.Join(os.TempDir(), "credentials-go-missing-cli-config.json"),
		"ALIBABA_CLOUD_CREDENTIALS_FILE":      filepath.Join(os.TempDir(), "credentials-go-missing-shared-credentials"),
		"ALIBABA_CLOUD_ECS_METADATA_DISABLED": "true",
	})
	defer restoreEnv()

	cred, err := credentials.NewCredential(nil)
	require.NoError(t, err)
	require.NotNil(t, cred)
	c, err := cred.GetCredential()
	require.NoError(t, err)
	require.NotNil(t, c)
	assert.NotEmpty(t, tea.StringValue(c.AccessKeyId))
	assert.NotEmpty(t, tea.StringValue(c.AccessKeySecret))
	assert.NotEmpty(t, tea.StringValue(c.SecurityToken))
	assert.Equal(t, "default", *c.Type)
	assert.Equal(t, "default/oidc_role_arn", *c.ProviderName)
}

func requireOIDCIntegration(t *testing.T) {
	t.Helper()

	if os.Getenv("SDK_OIDC_INTEGRATION") != "1" {
		t.Skip("live OIDC integration disabled")
	}
	for _, name := range []string{"ALIBABA_CLOUD_ROLE_ARN", "ALIBABA_CLOUD_OIDC_PROVIDER_ARN", "ALIBABA_CLOUD_OIDC_TOKEN_FILE"} {
		require.NotEmpty(t, os.Getenv(name), name)
	}
	_, err := os.Stat(os.Getenv("ALIBABA_CLOUD_OIDC_TOKEN_FILE"))
	require.NoError(t, err)
}

func setEnvForTest(envs map[string]string) func() {
	type envValue struct {
		value string
		ok    bool
	}

	original := make(map[string]envValue, len(envs))
	for key, value := range envs {
		oldValue, ok := os.LookupEnv(key)
		original[key] = envValue{
			value: oldValue,
			ok:    ok,
		}
		os.Setenv(key, value)
	}

	return func() {
		for key, old := range original {
			if old.ok {
				os.Setenv(key, old.value)
			} else {
				os.Unsetenv(key)
			}
		}
	}
}
