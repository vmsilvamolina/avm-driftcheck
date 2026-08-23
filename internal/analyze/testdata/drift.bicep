module sa 'br/public:avm/res/storage/storage-account:0.14.3' = {
  name: 'saDeployment'
  params: {
    name: 'mystorageacct01'
    allowBlobPublicAccess: true
    allowSharedKeyAccess: true
  }
}
