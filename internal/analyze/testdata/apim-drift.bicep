module apim 'br/public:avm/res/api-management/service:0.16.0' = {
  name: 'apimDeployment'
  params: {
    name: 'myapim01'
    publisherEmail: 'admin@contoso.com'
    publisherName: 'Contoso'
    customProperties: {
      'Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Ciphers.TripleDes168': 'True'
      'Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Ciphers.TLS_RSA_WITH_AES_128_CBC_SHA': 'False'
    }
  }
}
