module aks 'br/public:avm/res/container-service/managed-cluster:0.15.0' = {
  name: 'aksDeployment'
  params: {
    name: 'myaks01'
    primaryAgentPoolProfiles: [
      {
        name: 'system'
        count: 1
        vmSize: 'Standard_D2s_v5'
        mode: 'System'
      }
    ]
    enableRBAC: false
    disableLocalAccounts: false
    publicNetworkAccess: 'Enabled'
    azurePolicyEnabled: false
    kubeDashboardEnabled: true
  }
}
