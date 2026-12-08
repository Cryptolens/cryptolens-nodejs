const key = require('./methods/Key.js');
const data = require('./methods/Data');
const helpers = require('./methods/Helpers.js');
const product = require('./methods/Product.js');

module.exports = {
    Key : key,
    Helpers : helpers,
    Data: data,
    Product: product,
    LicenseServerMlDsa: require('./methods/LicenseServerMlDsa.js'),
    get OfflineUsageMlKem() {
        return require('./methods/OfflineUsageMlKem.js');
    }
}
