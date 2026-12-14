package credentials

import (
	"testing"

	"github.com/alibabacloud-go/tea/tea"
	"github.com/aliyun/credentials-go/credentials/providers"
	"github.com/stretchr/testify/assert"
)

func TestCredentialReportsPathWithSnapshot(t *testing.T) {
	credential, err := NewCredential(&Config{
		Type:            tea.String("sts"),
		AccessKeyId:     tea.String("ak"),
		AccessKeySecret: tea.String("sk"),
		SecurityToken:   tea.String("token"),
	})
	assert.Nil(t, err)

	model, err := credential.GetCredential()
	assert.Nil(t, err)
	assert.NotNil(t, model.CredentialPath)
	assert.Equal(t, "p,t", *model.CredentialPath)

	pathSource, ok := credential.(interface{ GetCredentialPath() *string })
	assert.True(t, ok)
	path := pathSource.GetCredentialPath()
	assert.NotNil(t, path)
	assert.Equal(t, "p,t", *path)
}

func TestCredentialPathAbsentForUnknownProvider(t *testing.T) {
	credential := FromCredentialsProvider("sts", fixedCredentialsProvider{})
	model, err := credential.GetCredential()
	assert.Nil(t, err)
	assert.Nil(t, model.CredentialPath)

	pathSource := credential.(interface{ GetCredentialPath() *string })
	assert.Nil(t, pathSource.GetCredentialPath())
}

type fixedCredentialsProvider struct{}

func (fixedCredentialsProvider) GetCredentials() (*providers.Credentials, error) {
	return &providers.Credentials{AccessKeyId: "ak", AccessKeySecret: "sk", SecurityToken: "token"}, nil
}

func (fixedCredentialsProvider) GetProviderName() string { return "custom" }
