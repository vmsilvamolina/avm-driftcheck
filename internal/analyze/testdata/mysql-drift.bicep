module mysql 'br/public:avm/res/db-for-my-sql/flexible-server:0.11.2' = {
  name: 'mysqlDeployment'
  params: {
    name: 'mymysql01'
    skuName: 'Standard_D2ds_v4'
    tier: 'GeneralPurpose'
    availabilityZone: -1
    publicNetworkAccess: 'Enabled'
    advancedThreatProtection: 'Disabled'
  }
}
