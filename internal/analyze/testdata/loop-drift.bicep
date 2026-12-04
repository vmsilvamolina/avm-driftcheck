param names array = [
  'mystorageacct01'
  'mystorageacct02'
]

module sa 'br/public:avm/res/storage/storage-account:0.14.3' = [for (n, i) in names: {
  name: 'sa-${i}'
  params: {
    name: n
    allowBlobPublicAccess: true
  }
}]
