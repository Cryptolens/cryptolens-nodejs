const got = require('got');
const helpers = require('../internal/HelperMethods.js');
const mldsa = require('./LicenseServerMlDsa.js');

async function requestLicense(action, token, publicKey, productId, licenseKey, parameters, serverUrl, rsaOptions) {
    const baseUrl = serverUrl.replace(/\/$/, '');
    if (!mldsa.usesLegacyRsa(publicKey)) {
        return mldsa.requestVerifiedLicense(action, token, publicKey, productId, licenseKey, parameters, baseUrl);
    }

    // A malformed public key must fail before Activate can register a device.
    const rsaKey = helpers.ReadRsaPublicKey(publicKey);
    const response = await helpers.CallAPI(`${baseUrl}/api/key/${action}`, {
        ...parameters,
        token,
        ProductId: productId,
        Key: licenseKey,
        Sign: true,
        SignMethod: 1,
        ModelVersion: 3
    });
    const license = helpers.ReadRsaLicense(response, rsaKey);
    return helpers.CheckRequest(license, productId, licenseKey, rsaOptions);
}

module.exports = class Key {

    static withSigning({ publicKey, signatureAlgorithm, serverUrl = 'https://api.cryptolens.io' }) {
        const algorithm = mldsa.usesLegacyRsa(publicKey) ? 'rsa' : 'ml-dsa-44';
        if (signatureAlgorithm !== undefined && signatureAlgorithm !== algorithm) {
            throw new RangeError('The signature algorithm does not match the public key.');
        }

        const address = new URL(serverUrl);
        if (!['http:', 'https:'].includes(address.protocol) || address.username || address.password ||
            address.search || address.hash) {
            throw new TypeError('Supply an HTTP or HTTPS License Server base URL.');
        }
        return {
            activate: (token, productId, key, machineCode = '', floatingTimeInterval = 0) =>
                requestLicense('Activate', token, publicKey, productId, key,
                    { MachineCode: machineCode, FloatingTimeInterval: floatingTimeInterval }, address.href),
            getKey: (token, productId, key) =>
                requestLicense('GetKey', token, publicKey, productId, key, {}, address.href)
        };
    }

    static Activate(token, publicKey, ProductId, Key, MachineCode = "", FriendlyName = "", FieldsToReturn = 0, Metadata = false, FloatingTimeInterval = 0, MaxOverdraft = 0, LicenseServerUrl = "https://api.cryptolens.io") {
        return requestLicense('Activate', token, publicKey, ProductId, Key, {
            MachineCode, FriendlyName, FieldsToReturn, Metadata, FloatingTimeInterval, MaxOverdraft
        }, LicenseServerUrl, { allowHiddenKey: true });
    }

    static Deactivate(token, ProductId, Key, MachineCode = "", Floating = false, OSInfo = null, LicenseServerUrl = "https://api.cryptolens.io") {
        return new Promise(async (resolve, reject) => {
            try {
                const formBody = {
                    token: token,
                    ProductId: ProductId,
                    Key: Key,
                    MachineCode: MachineCode,
                    Floating: Floating,
                    OSInfo: OSInfo
                }

                const res = await helpers.CallAPI(`${LicenseServerUrl}/api/key/Deactivate`, formBody)
                resolve(res.message)
            } catch (error) {
                reject(error);
            }
        });
    }

    static GetKey(token, publicKey, ProductId, Key, FieldsToReturn = 0, Metadata = false, LicenseServerUrl = "https://api.cryptolens.io") {
        return requestLicense('GetKey', token, publicKey, ProductId, Key, {
            FieldsToReturn, Metadata
        }, LicenseServerUrl, { allowHiddenKey: true });
    }

    static CreateKeyFromTemplate(token, LicenseTemplateId, LicenseServerUrl = "https://api.cryptolens.io") {
        return new Promise(async (resolve, reject) => {
            try {
                const formBody = {
                    token: token,
                    LicenseTemplateId: LicenseTemplateId
                }

                const res = await helpers.CallAPI(`${LicenseServerUrl}/api/key/CreateKeyFromTemplate`, formBody)
                resolve(res.key)
            } catch (error) {
                reject(error);
            }
        });
    }

    static CreateTrialKey(token, ProductId, MachineCode = "", LicenseServerUrl = "https://api.cryptolens.io") {
        return new Promise(async (resolve, reject) => {
            try {
                const body = await got
                    .post(`${LicenseServerUrl}/api/key/CreateTrialKey`, {
                        form: {
                            token: token,
                            ProductId: ProductId,
                            MachineCode: MachineCode,
                        },
                    })
                    .json();
                console.log(body);
                if (body.result == "1") {
                    console.warn(body.message);
                    resolve(null);
                } else {
                    console.warn(body.message);
                    resolve(body.key);
                }
            } catch (error) {
                reject(error);
            }
        });
    }

    static CreateKey(
        token,
        ProductId,
        Period,
        Notes = "",
        Block = false,
        CustomerId = null,
        TrialActivation = false,
        MaxNoOfMachines = 0,
        AllowedMachines = null,
        ResellerId = 0,
        NoOfKeys = 1,
        F1 = false,
        F2 = false,
        F3 = false,
        F4 = false,
        F5 = false,
        F6 = false,
        F7 = false,
        F8 = false,
        NewCustomer = false,
        AddOrUseExistingCustomer = false,
        LicenseServerUrl = "https://api.cryptolens.io"
    ) {
        return new Promise((resolve, reject) => {
            (async () => {
                try {
                    const body = await got
                        .post(`${LicenseServerUrl}/api/key/CreateKey`, {
                            form: {
                                token: token,
                                ProductId: ProductId,
                                Period: Period,
                                Notes: Notes,
                                Block: Block,
                                CustomerId: CustomerId,
                                TrialActivation: TrialActivation,
                                MaxNoOfMachines: MaxNoOfMachines,
                                AllowedMachines: AllowedMachines,
                                ResellerId: ResellerId,
                                NoOfKeys: NoOfKeys,
                                F1: F1,
                                F2: F2,
                                F3: F3,
                                F4: F4,
                                F5: F5,
                                F6: F6,
                                F7: F7,
                                F8: F8,
                                NewCustomer : NewCustomer,
                                AddOrUseExistingCustomer : AddOrUseExistingCustomer
                            },
                        })
                        .json();

                    if (body.result == "1") {
                        console.warn(body.message);
                        resolve(null);
                    } else {
                        console.warn(body.message);
                        resolve(body);
                    }
                } catch (error) {
                    reject(error);
                }
            })();
        });
    }


    static ExtendLicense(token, ProductId, Key, NoOfDays = 0, LicenseServerUrl = "https://api.cryptolens.io") {
        return new Promise(async (resolve, reject) => {
            try {
                const formBody = {
                    token: token,
                    productId: ProductId,
                    key: Key,
                    noOfDays: NoOfDays
                }

                const res = await helpers.CallAPI(`${LicenseServerUrl}/api/key/ExtendLicense`, formBody)
                resolve(res)
            } catch (error) {
                reject(error);
            }
        });
    }

    static AddFeature(token, ProductId, Key, Feature, LicenseServerUrl = "https://api.cryptolens.io") {
        return new Promise(async (resolve, reject) => {
            try {
                const formBody = {
                    token: token,
                    productId: ProductId,
                    key: Key,
                    feature: Feature
                }

                const res = await helpers.CallAPI(`${LicenseServerUrl}/api/key/AddFeature`, formBody)
                resolve(res)
            } catch (error) {
                reject(error);
            }
        });
    }

    static RemoveFeature(token, ProductId, Key, Feature, LicenseServerUrl = "https://api.cryptolens.io") {
        return new Promise(async (resolve, reject) => {
            try {
                const formBody = {
                    token: token,
                    productId: ProductId,
                    key: Key,
                    feature: Feature
                }

                const res = await helpers.CallAPI(`${LicenseServerUrl}/api/key/RemoveFeature`, formBody)
                resolve(res)
            } catch (error) {
                reject(error);
            }
        });
    }

    static ChangeNotes(token, ProductId, Key, Notes, LicenseServerUrl = "https://api.cryptolens.io") {
        return new Promise(async (resolve, reject) => {
            try {
                const formBody = {
                    token: token,
                    productId: ProductId,
                    key: Key,
                    notes: Notes
                }

                const res = await helpers.CallAPI(`${LicenseServerUrl}/api/key/ChangeNotes`, formBody)
                resolve(res)
            } catch (error) {
                reject(error);
            }
        });
    }
    
    static BlockKey(token, ProductId, Key, LicenseServerUrl = "https://api.cryptolens.io") {
        return new Promise(async (resolve, reject) => {
            try {
                const formBody = {
                    token: token,
                    productId: ProductId,
                    key: Key,
                }

                const res = await helpers.CallAPI(`${LicenseServerUrl}/api/key/BlockKey`, formBody)
                resolve(res)
            } catch (error) {
                reject(error);
            }
        });
    }

}
