module pg 'br/public:avm/res/db-for-postgre-sql/flexible-server:0.16.2' = {
  name: 'pgDeployment'
  params: {
    name: 'mypg01'
    skuName: 'Standard_D2s_v3'
    tier: 'GeneralPurpose'
    availabilityZone: -1
    publicNetworkAccess: 'Enabled'
    serverThreatProtection: 'Disabled'
    enableAdvancedThreatProtection: false
  }
}
