module acr 'br/public:avm/res/container-registry/registry:0.9.3' = {
  name: 'acrDeployment'
  params: {
    name: 'myacrregistry01'
    anonymousPullEnabled: true
  }
}
