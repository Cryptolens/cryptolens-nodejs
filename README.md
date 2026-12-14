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

## Choose the signature algorithm in configuration

Existing `Key.Activate` and `Key.GetKey` calls also accept ML-DSA public keys
in the existing `rsaPubKey` argument. `Helpers.SaveAsString` and
`Helpers.LoadFromString` use the matching signature format for saved responses.

The configured Activate and GetKey methods return verified claims. RSA is the default and uses `RSAKeyValue` XML. To use ML-DSA-44, supply the trusted public key as a PEM string or a single line of standard Base64 containing its DER SubjectPublicKeyInfo, without the PEM header and footer. The existing ML-DSA verification helpers accept both key encodings.

Replace the example strings with your trusted public key, access token, and license key. Set the machine code and product ID for your application. For on-premises licensing, set `serverUrl` to the local License Server address, such as `http://licenses.internal:8080`. Use the publisher key for hosted or relayed signatures and the server response key for locally signed licenses. Apply the application's machine, expiry and lease policy after verification.

The existing `Key` methods and `Helpers.LoadFromString` select the algorithm from the trusted key. Use RSA XML for RSA or the PEM or one-line public key for ML-DSA-44. Run this snippet inside an async function. The offline loader verifies the signature. Check its result and compare the signed product ID and license key to the expected values.

Call the operation you need. Activate can assign a device, GetKey reads the license, and loading a file works offline.

```javascript
const { readFileSync } = require('node:fs');
const { Key, Helpers } = require('cryptolens');

const publicKey = "YOUR_ONE_LINE_ML_DSA_44_PUBLIC_KEY";
const token = "YOUR_ACTIVATE_AND_GET_KEY_ACCESS_TOKEN";
const key = "YOUR_LICENSE_KEY";
const productId = 1234;

const activated = await Key.Activate(token, publicKey, productId, key, machineCode);
const current = await Key.GetKey(token, publicKey, productId, key);
const loaded = Helpers.LoadFromString(publicKey, readFileSync('license.skm', 'utf8'));
```

### Verifying ML-DSA activation files

Call `LicenseServerMlDsa.verifyActivationFile` with the downloaded `.skm` path, the trusted publisher public key in SubjectPublicKeyInfo PEM, the expected product ID, and the expected license key. The file loader accepts files up to 8 MiB and returns the verified license claims.

For a response signed by a local License Server, use `LicenseServerMlDsa.verifyLicense` with the trusted License Server response public key. If the server forwards a hosted response, verify it with the trusted publisher public key. Apply the application's expiry, machine, and lease rules to the authenticated claims.
