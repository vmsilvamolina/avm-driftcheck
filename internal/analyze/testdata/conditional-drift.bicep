param deployRegistry bool = true

module acr 'br/public:avm/res/container-registry/registry:0.9.3' = if (deployRegistry) {
  name: 'acrDeployment'
  params: {
    name: 'myregistry01'
    anonymousPullEnabled: true
  }
}
