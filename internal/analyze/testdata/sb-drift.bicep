module sb 'br/public:avm/res/service-bus/namespace:0.17.2' = {
  name: 'sbDeployment'
  params: {
    name: 'mysb01'
    disableLocalAuth: false
    minimumTlsVersion: '1.1'
    requireInfrastructureEncryption: false
  }
}
