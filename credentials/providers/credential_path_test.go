package providers

import (
	"io/ioutil"
	"os"
	"path"
	"testing"

	httputil "github.com/aliyun/credentials-go/credentials/internal/http"
	"github.com/aliyun/credentials-go/credentials/internal/utils"
	"github.com/stretchr/testify/assert"
)

func mockAssumeRoleOK(t *testing.T) func() {
	original := httpDo
	httpDo = func(req *httputil.Request) (res *httputil.Response, err error) {
		return &httputil.Response{
			StatusCode: 200,
			Body:       []byte(`{"Credentials": {"AccessKeyId":"saki","AccessKeySecret":"saks","Expiration":"2099-10-20T04:27:09Z","SecurityToken":"token"}}`),
		}, nil
	}
	return func() { httpDo = original }
}

func TestCredentialPathStatic(t *testing.T) {
	ak, err := NewStaticAKCredentialsProviderBuilder().WithAccessKeyId("ak").WithAccessKeySecret("sk").Build()
	assert.Nil(t, err)
	cc, err := ak.GetCredentials()
	assert.Nil(t, err)
	assert.Equal(t, "p,a", cc.CredentialPath)

	sts, err := NewStaticSTSCredentialsProviderBuilder().WithAccessKeyId("ak").WithAccessKeySecret("sk").WithSecurityToken("token").Build()
	assert.Nil(t, err)
	cc, err = sts.GetCredentials()
	assert.Nil(t, err)
	assert.Equal(t, "p,t", cc.CredentialPath)
}

func TestCredentialPathEnvironmentAKAndSTS(t *testing.T) {
	rollback := utils.Memory("ALIBABA_CLOUD_ACCESS_KEY_ID", "ALIBABA_CLOUD_ACCESS_KEY_SECRET", "ALIBABA_CLOUD_SECURITY_TOKEN")
	defer rollback()

	os.Setenv("ALIBABA_CLOUD_ACCESS_KEY_ID", "ak")
	os.Setenv("ALIBABA_CLOUD_ACCESS_KEY_SECRET", "sk")
	os.Unsetenv("ALIBABA_CLOUD_SECURITY_TOKEN")

	env, err := NewEnvironmentVariableCredentialsProviderBuilder().Build()
	assert.Nil(t, err)
	cc, err := env.GetCredentials()
	assert.Nil(t, err)
	assert.Equal(t, "e,a", cc.CredentialPath)

	os.Setenv("ALIBABA_CLOUD_SECURITY_TOKEN", "token")
	env, err = NewEnvironmentVariableCredentialsProviderBuilder().Build()
	assert.Nil(t, err)
	cc, err = env.GetCredentials()
	assert.Nil(t, err)
	assert.Equal(t, "e,t", cc.CredentialPath)
}

func TestCredentialPathAssumeRoleOverEnvironment(t *testing.T) {
	rollback := utils.Memory("ALIBABA_CLOUD_ACCESS_KEY_ID", "ALIBABA_CLOUD_ACCESS_KEY_SECRET", "ALIBABA_CLOUD_SECURITY_TOKEN")
	defer rollback()
	defer mockAssumeRoleOK(t)()

	os.Setenv("ALIBABA_CLOUD_ACCESS_KEY_ID", "ak")
	os.Setenv("ALIBABA_CLOUD_ACCESS_KEY_SECRET", "sk")
	os.Unsetenv("ALIBABA_CLOUD_SECURITY_TOKEN")

	env, err := NewEnvironmentVariableCredentialsProviderBuilder().Build()
	assert.Nil(t, err)
	ram, err := NewRAMRoleARNCredentialsProviderBuilder().
		WithCredentialsProvider(env).
		WithRoleArn("acs:ram::1234567890123456:role/demo").
		WithRoleSessionName("session").
		Build()
	assert.Nil(t, err)
	cc, err := ram.GetCredentials()
	assert.Nil(t, err)
	assert.Equal(t, "e,a,r,t", cc.CredentialPath)
	assert.Equal(t, "ram_role_arn/env", cc.ProviderName)

	os.Setenv("ALIBABA_CLOUD_SECURITY_TOKEN", "token")
	envWithSTS, err := NewEnvironmentVariableCredentialsProviderBuilder().Build()
	assert.Nil(t, err)
	ramWithSTS, err := NewRAMRoleARNCredentialsProviderBuilder().
		WithCredentialsProvider(envWithSTS).
		WithRoleArn("acs:ram::1234567890123456:role/demo").
		WithRoleSessionName("session").
		Build()
	assert.Nil(t, err)
	cc, err = ramWithSTS.GetCredentials()
	assert.Nil(t, err)
	assert.Equal(t, "e,t,r,t", cc.CredentialPath)

	// A second AssumeRole keeps every observed action in order.
	ramTwice, err := NewRAMRoleARNCredentialsProviderBuilder().
		WithCredentialsProvider(ram).
		WithRoleArn("acs:ram::1234567890123456:role/demo2").
		WithRoleSessionName("session2").
		Build()
	assert.Nil(t, err)
	cc, err = ramTwice.GetCredentials()
	assert.Nil(t, err)
	assert.Equal(t, "e,a,r,t,r,t", cc.CredentialPath)
}

func TestCredentialPathOIDCSources(t *testing.T) {
	rollback := utils.Memory("ALIBABA_CLOUD_OIDC_TOKEN", "ALIBABA_CLOUD_OIDC_TOKEN_FILE", "ALIBABA_CLOUD_OIDC_PROVIDER_ARN", "ALIBABA_CLOUD_ROLE_ARN")
	defer rollback()
	os.Unsetenv("ALIBABA_CLOUD_OIDC_TOKEN")
	os.Unsetenv("ALIBABA_CLOUD_OIDC_TOKEN_FILE")
	defer mockAssumeRoleOK(t)()

	tempDir, err := ioutil.TempDir("", "credential-path")
	assert.Nil(t, err)
	defer os.RemoveAll(tempDir)
	tokenFile := path.Join(tempDir, "oidc.token")
	err = ioutil.WriteFile(tokenFile, []byte("raw-token"), 0644)
	assert.Nil(t, err)

	cases := []struct {
		name   string
		setup  func()
		clean  func()
		build  func() (*OIDCCredentialsProvider, error)
		expect string
	}{
		{
			name: "explicit token",
			build: func() (*OIDCCredentialsProvider, error) {
				return NewOIDCCredentialsProviderBuilder().
					WithOIDCToken("explicit-token").
					WithOIDCProviderARN("provider-arn").
					WithRoleArn("role-arn").
					Build()
			},
			expect: "p,w,t",
		},
		{
			name:  "environment token",
			setup: func() { os.Setenv("ALIBABA_CLOUD_OIDC_TOKEN", "env-token") },
			clean: func() { os.Unsetenv("ALIBABA_CLOUD_OIDC_TOKEN") },
			build: func() (*OIDCCredentialsProvider, error) {
				return NewOIDCCredentialsProviderBuilder().
					WithOIDCProviderARN("provider-arn").
					WithRoleArn("role-arn").
					Build()
			},
			expect: "e,w,t",
		},
		{
			name: "explicit token file",
			build: func() (*OIDCCredentialsProvider, error) {
				return NewOIDCCredentialsProviderBuilder().
					WithOIDCTokenFilePath(tokenFile).
					WithOIDCProviderARN("provider-arn").
					WithRoleArn("role-arn").
					Build()
			},
			expect: "p,o,w,t",
		},
		{
			name:  "environment token file",
			setup: func() { os.Setenv("ALIBABA_CLOUD_OIDC_TOKEN_FILE", tokenFile) },
			clean: func() { os.Unsetenv("ALIBABA_CLOUD_OIDC_TOKEN_FILE") },
			build: func() (*OIDCCredentialsProvider, error) {
				return NewOIDCCredentialsProviderBuilder().
					WithOIDCProviderARN("provider-arn").
					WithRoleArn("role-arn").
					Build()
			},
			expect: "e,o,w,t",
		},
	}

	for _, c := range cases {
		if c.setup != nil {
			c.setup()
		}
		provider, err := c.build()
		assert.Nil(t, err, c.name)
		if err == nil {
			cc, err := provider.GetCredentials()
			assert.Nil(t, err, c.name)
			assert.Equal(t, c.expect, cc.CredentialPath, c.name)
		}
		if c.clean != nil {
			c.clean()
		}
	}
}

func TestCredentialPathOIDCKeepsTheSourceOfEachSuccessfulExchange(t *testing.T) {
	defer utils.Memory("ALIBABA_CLOUD_OIDC_TOKEN", "ALIBABA_CLOUD_OIDC_TOKEN_FILE")()
	os.Unsetenv("ALIBABA_CLOUD_OIDC_TOKEN")
	os.Unsetenv("ALIBABA_CLOUD_OIDC_TOKEN_FILE")
	dir, err := ioutil.TempDir("", "credential-path-oidc")
	if !assert.NoError(t, err) {
		return
	}
	defer os.RemoveAll(dir)
	file := path.Join(dir, "token")
	if !assert.NoError(t, ioutil.WriteFile(file, []byte("file-token"), 0600)) {
		return
	}

	provider, err := NewOIDCCredentialsProviderBuilder().
		WithRoleArn("role").WithOIDCProviderARN("idp").WithOIDCTokenFilePath(file).Build()
	if !assert.NoError(t, err) {
		return
	}
	original := httpDo
	defer func() { httpDo = original }()
	var sent []string
	httpDo = func(req *httputil.Request) (*httputil.Response, error) {
		sent = append(sent, req.Form["OIDCToken"])
		return &httputil.Response{StatusCode: 200, Body: []byte(`{"Credentials":{"AccessKeyId":"ak","AccessKeySecret":"sk","SecurityToken":"sts","Expiration":"2099-10-20T04:27:09Z"}}`)}, nil
	}

	os.Setenv("ALIBABA_CLOUD_OIDC_TOKEN", "env-token")
	first, err := provider.GetCredentials()
	if !assert.NoError(t, err) {
		return
	}
	assert.Equal(t, "e,w,t", first.CredentialPath)

	os.Unsetenv("ALIBABA_CLOUD_OIDC_TOKEN")
	cached, err := provider.GetCredentials()
	if !assert.NoError(t, err) {
		return
	}
	assert.Equal(t, "e,w,t", cached.CredentialPath)
	assert.Equal(t, []string{"env-token"}, sent)

	provider.expirationTimestamp = 0
	refreshed, err := provider.GetCredentials()
	if assert.NoError(t, err) {
		assert.Equal(t, "p,o,w,t", refreshed.CredentialPath)
		assert.Equal(t, []string{"env-token", "file-token"}, sent)
	}
}

func TestCredentialPathProfileUsesSTSToAssumeRole(t *testing.T) {
	original := httpDo
	defer func() { httpDo = original }()
	httpDo = func(req *httputil.Request) (*httputil.Response, error) {
		assert.Equal(t, "base-token", req.Queries["SecurityToken"])
		return &httputil.Response{
			StatusCode: 200,
			Body:       []byte(`{"Credentials":{"AccessKeyId":"role-ak","AccessKeySecret":"role-sk","SecurityToken":"role-token","Expiration":"2099-10-20T04:27:09Z"}}`),
		}, nil
	}

	dir, err := ioutil.TempDir("", "credential-path-profile")
	if !assert.NoError(t, err) {
		return
	}
	defer os.RemoveAll(dir)
	file := path.Join(dir, "config.json")
	err = ioutil.WriteFile(file, []byte(`{"current":"test","profiles":[{"name":"test","mode":"RamRoleArn","access_key_id":"ak","access_key_secret":"sk","sts_token":"base-token","ram_role_arn":"acs:ram::1234567890123456:role/demo","ram_session_name":"session"}]}`), 0600)
	if !assert.NoError(t, err) {
		return
	}
	provider, err := NewCLIProfileCredentialsProviderBuilder().WithProfileFile(file).Build()
	if !assert.NoError(t, err) {
		return
	}
	credential, err := provider.GetCredentials()
	if assert.NoError(t, err) {
		assert.Equal(t, "c,t,r,t", credential.CredentialPath)
	}
}

func TestCredentialPathProfileSourceRewrite(t *testing.T) {
	cases := []struct{ inner, source, expect string }{
		{"p,a", "c", "c,a"},
		{"p,t", "c", "c,t"},
		{"p,o,w,t", "c", "c,o,w,t"},
		{"p,a,r,t", "c", "c,a,r,t"},
		{"p,a,r,t,r,t", "c", "c,a,r,t,r,t"},
		{"p,a", "s", "s,a"},
		{"p,t", "s", "s,t"},
	}
	for _, c := range cases {
		assert.Equal(t, c.expect, rewriteCredentialPathSource(c.inner, c.source), c.inner)
	}
	assert.Equal(t, "c,a", credentialPathFromProfile("", "c", ""))
	assert.Equal(t, "c,t", credentialPathFromProfile("", "c", "token"))
	assert.Equal(t, "c,t,r,t", credentialPathFromProfile("p,t,r,t", "c", "token"))
	assert.Equal(t, "m,t", credentialPathFromProfile("m,t", "c", "token"))
	assert.Equal(t, "i,f,t", credentialPathFromProfile("i,f,t", "c", "token"))
	assert.Equal(t, "e,w,t", credentialPathFromProfile("e,w,t", "c", "token"))
	assert.Equal(t, "c,o,w,t", credentialPathFromProfile("p,o,w,t", "c", "token"))
}

type fixedProvider struct {
	cc *Credentials
}

func (p *fixedProvider) GetCredentials() (*Credentials, error) { return p.cc, nil }
func (p *fixedProvider) GetProviderName() string               { return "env" }

func TestCredentialPathDefaultPropagatesInnerPath(t *testing.T) {
	inner := &fixedProvider{cc: &Credentials{AccessKeyId: "ak", AccessKeySecret: "sk", ProviderName: "env", CredentialPath: "e,a"}}
	defaultProvider := &DefaultCredentialsProvider{providerChain: []CredentialsProvider{inner}}
	cc, err := defaultProvider.GetCredentials()
	assert.Nil(t, err)
	assert.Equal(t, "default/env", cc.ProviderName)
	assert.Equal(t, "e,a", cc.CredentialPath)
}

func TestCredentialPathStaticProviderMaterialSource(t *testing.T) {
	rollback := utils.Memory("ALIBABA_CLOUD_ACCESS_KEY_ID", "ALIBABA_CLOUD_ACCESS_KEY_SECRET", "ALIBABA_CLOUD_SECURITY_TOKEN")
	defer rollback()
	os.Setenv("ALIBABA_CLOUD_ACCESS_KEY_ID", "env-ak")
	os.Setenv("ALIBABA_CLOUD_ACCESS_KEY_SECRET", "env-sk")
	os.Setenv("ALIBABA_CLOUD_SECURITY_TOKEN", "env-token")

	ak, err := NewStaticAKCredentialsProviderBuilder().Build()
	assert.Nil(t, err)
	cc, err := ak.GetCredentials()
	assert.Nil(t, err)
	assert.Equal(t, "e,a", cc.CredentialPath)

	sts, err := NewStaticSTSCredentialsProviderBuilder().Build()
	assert.Nil(t, err)
	cc, err = sts.GetCredentials()
	assert.Nil(t, err)
	assert.Equal(t, "e,t", cc.CredentialPath)

	mixed, err := NewStaticAKCredentialsProviderBuilder().WithAccessKeyId("param-ak").Build()
	assert.Nil(t, err)
	cc, err = mixed.GetCredentials()
	assert.Nil(t, err)
	assert.Equal(t, "m,a", cc.CredentialPath)

	params, err := NewStaticAKCredentialsProviderBuilder().WithAccessKeyId("param-ak").WithAccessKeySecret("param-sk").Build()
	assert.Nil(t, err)
	cc, err = params.GetCredentials()
	assert.Nil(t, err)
	assert.Equal(t, "p,a", cc.CredentialPath)
}
