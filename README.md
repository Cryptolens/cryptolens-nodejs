# Cryptolens Client API for NodeJS

This library contains helper methods to verify licenses in NodeJS.

## Installation

```bash 
npm add cryptolens
```

## Example

### Key Verification
To verify a license key, you can use the code below. The RSAPublicKey, token and the product id can be found on [this page](https://help.cryptolens.io/examples/key-verification).

```js
const key = require('cryptolens').Key;
const Helpers = require('cryptolens').Helpers;

var RSAPubKey = "Your RSA Public key, which can be found here: https://app.cryptolens.io/User/Security";
var result = key.Activate(token="Access token with with Activate permission", RSAPubKey, ProductId=3349, Key="GEBNC-WZZJD-VJIHG-GCMVD", MachineCode=Helpers.GetMachineCode());

result.then(function(license) {

    // success
    
    // Please see https://app.cryptolens.io/docs/api/v3/model/LicenseKey for a complete list of parameters.
    console.log(license.Created);

}).catch(function(error) {
    // in case of an error, an Error object is returned.
    console.log(error.message);
});
```

### Offline activation (saving/loading licenses)
Assuming the license key verification was successful, we can save the result in a file so that we can use it instead of contacting Cryptolens.

First, we need to add the reference to the helper methods:

```js
const Helpers = require('cryptolens').Helpers;
```

We can now proceed and save it as a string.

```js
var licenseString = Helpers.SaveAsString(license);
```

When loading it back, we can use the code below:
```js
var license = Helpers.LoadFromString(RSAPubKey, licenseString);
```

If you want to make sure that the license file is not too old, you can specify the maximum number of days as shown below (after 30 days, this method will return null).
```js
var license = Helpers.LoadFromString(RSAPubKey, licenseString, 30);
```

## Devolens License Server ML-DSA pilot

On Node.js 24.7 or later with ML-DSA key and signature support, use `LicenseServerMlDsa.verifyLicense` with the response JSON, pinned public key PEM, product ID and license key.

Request the pilot format from the on-premises License Server with `LicenseFormat=MLDsaV1` on the form POST to `Activate` or `GetKey`. Apply the application's machine, lease and expiry rules to the authenticated claims. Existing RSA requests use the established SDK methods.

## Hosted ML-DSA licenses

Use `LicenseServerMlDsa.activateHosted(token, publisherKeyPem, productId, licenseKey, machineCode)` and `LicenseServerMlDsa.getHostedKey(token, publisherKeyPem, productId, licenseKey)`.

These methods send `LicenseFormat=MLDsaV1` to `https://api.cryptolens.io` and verify the response using your trusted publisher public key before returning claims. Use GetKey to retrieve license state without activating a device. Your application still applies its license policy to the verified claims.

### Verifying ML-DSA activation files

Call `LicenseServerMlDsa.verifyActivationFile` with the downloaded `.skm` path, the trusted publisher public key in SubjectPublicKeyInfo PEM, the expected product ID, and the expected license key. The file loader accepts files up to 8 MiB and returns the verified license claims.

For a response signed by a local License Server, use `LicenseServerMlDsa.verifyLicense` with the trusted License Server response public key. If the server forwards a hosted response, verify it with the trusted publisher public key. Apply the application's expiry, machine, and lease rules to the authenticated claims.

## ML-DSA delegated login

Use `LicenseServerMlDsa.beginDelegatedLogin(parentToken, machineCode, appName, expires)` on Node.js 24.15 or newer with ML-DSA context and raw-public-key support. Open `approvalUrl` in the user's browser, then call `complete()` until it returns a token. It returns `null` while approval is pending. Call `getDelegatedLicenses(token, publisherPublicKeyPem, machineCode)` with the publisher key obtained separately.

Use a parent token authorized for delegated login. The approval opens in the user's browser, and only the requested GetLicenseKeys scope is included. The verified collection covers the license claims, authorized machines, and signing time. Existing RSA licensing calls keep their current behavior.


## ML-KEM offline usage uploads

Use Node.js 24 with native ML-KEM support. Call `OfflineUsageMlKem.createUpload(publicKeyPem, productId, licenseKey, batchId, entries)` with entries such as `{ dataObjectId: 123n, increment: 2 }`. Pass the result to `await OfflineUsageMlKem.uploadValues(token, upload)`. Use a `bigint` for IDs beyond JavaScript's safe integer range.

Copy the offline usage encryption public key from the Devolens Security page. Use a new nonzero UUID for each batch of 1 to 1000 counter updates and keep the prepared upload for retries. Each entry contains a data object ID and a signed increment. Uploads go to the hosted API over HTTPS and require a token with the applicable increment or decrement scope. Check the API result and retain the batch until Devolens confirms success.
