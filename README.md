# Devolens Node.js SDK for Software Licensing

[Devolens](https://devolens.com/) (formerly Cryptolens) helps you activate license keys and verify licenses in your Node.js applications.

For example, if your customer runs your application on a computer with intermittent internet access, you can save the signed license after activation and verify it locally the next time the application starts.

You decide how often the application needs to reconnect. The [offline example](#offline-activation-savingloading-licenses) shows how to accept a signed response for up to 30 days. You still need to check the license expiry date separately.

## Installation

```bash
npm install cryptolens@^1.1.0
```

## Example

### Key Verification

To verify a license key, you can use the code below. You can find your product ID and a license key on the [product page](https://app.cryptolens.io/Product). When creating the [access token](https://help.cryptolens.io/getting-started/access-token#how-do-i-create-an-access-token), please make sure that **Activate** is checked.

For `publicKey`, you can use either your [RSA public key](https://help.cryptolens.io/getting-started/access-token#where-do-i-find-my-rsa-public-key) from QuickStart or the one-line [ML-DSA Publisher Public Key](https://help.cryptolens.io/getting-started/access-token#where-do-i-find-my-ml-dsa-publisher-public-key) from Account Security. The same code works for both. ML-DSA-44 requires Node.js 24.7 or later with ML-DSA support.

```javascript
const { Key, Helpers } = require('cryptolens');

const token = "YOUR_ACCESS_TOKEN";
const publicKey = "YOUR_PUBLIC_KEY";
const productId = 3349;
const licenseKey = "GEBNC-WZZJD-VJIHG-GCMVD";
const machineCode = Helpers.GetMachineCode(); // Use "" if your application does not lock licenses to a device.

Key.Activate(token, publicKey, productId, licenseKey, machineCode)
    .then(license => {
        if (machineCode !== "" && !Helpers.IsOnRightMachineCustom(license, machineCode)) {
            throw new Error("This license is not activated on this device.");
        }

        // Please see https://app.cryptolens.io/docs/api/v3/model/LicenseKey for a complete list of parameters.
        console.log(license.Created);
    })
    .catch(error => {
        // In case of an error, an Error object is returned.
        console.error(error.message);
    });
```

`Key.Activate` verifies the signature using the public key you supply. It also checks the product ID and license key. With RSA, the license key can only be checked if the access token allows `Key` to be returned. You can read more about [what else to check](https://help.cryptolens.io/examples/key-verification#does-a-successful-api-response-mean-the-license-is-valid) in the key verification tutorial.

To retrieve information about a license key without activating it, you can use `Key.GetKey(token, publicKey, productId, licenseKey)` instead. This requires the **Get Key** permission.

### Offline Activation (Saving/Loading Licenses)

Assuming the license key verification was successful, we can save the result in a file so that we don't have to contact Devolens each time the application starts.

In the example above, add the following line just before `console.log(license.Created)`.

```javascript
// After successful activation, save the signed response.
require('fs').writeFileSync('licensefile.skm', Helpers.SaveAsString(license));
```

When loading it back, we can use the code below with the same public key, product ID, license key and machine code.

```javascript
const { Helpers } = require('cryptolens');

const publicKey = "YOUR_PUBLIC_KEY";
const productId = 3349;
const licenseKey = "GEBNC-WZZJD-VJIHG-GCMVD";
const machineCode = Helpers.GetMachineCode(); // Use "" if your application does not lock licenses to a device.

// On the next app launch, verify the saved license without an API call.
const fs = require('fs');
const saved = fs.existsSync('licensefile.skm')
    ? fs.readFileSync('licensefile.skm', 'utf8')
    : null;
const license = saved && Helpers.LoadForKey(publicKey, saved, productId, licenseKey, 30);

if (!license || (machineCode !== "" && !Helpers.IsOnRightMachineCustom(license, machineCode))) {
    // Ask the user to reconnect and activate again.
    console.error("Please reconnect and activate again.");
} else {
    console.log(license.Created);
}
```

If you want to make sure that the license file is not too old, you can specify the maximum number of days as the last argument to `Helpers.LoadForKey`. In our case, the method will return `null` after 30 days, even if the license has not expired.

For `Helpers.LoadForKey` to work, please make sure `Key` is included in the file. If you only have a [license file](https://help.cryptolens.io/examples/offline-verification#example-code-1) and no license key to compare it with, you can use `Helpers.LoadFromString` and check the product ID yourself.

## Upgrading from 1.0

If you are using RSA, you can continue using `Key.Activate`, `Key.GetKey` and `Helpers.LoadFromString` as before. The first two methods compare license keys without regard to case.

To switch to ML-DSA-44, replace your RSA public key with your ML-DSA Publisher Public Key (one-line Base64 or PEM). If you have saved the license in a file, activate it again and save the new file.

If you have hidden `Key` using your access token or `FieldsToReturn`, please include it when using ML-DSA-44, `Key.withSigning` or `Helpers.LoadForKey`.

## License Server

If you are using the [License Server](https://help.cryptolens.io/feature/license-server/index#ml-dsa-license-responses), you can specify its address as shown below. Use the License Server response public key for licenses it signs locally and your publisher public key for licenses signed by Devolens.

```javascript
const { Key } = require('cryptolens');

const key = Key.withSigning({
    publicKey: "YOUR_PUBLIC_KEY",
    serverUrl: "https://licenses.example.com"
});

key.activate("YOUR_ACCESS_TOKEN", 3349, "GEBNC-WZZJD-VJIHG-GCMVD", "YOUR_MACHINE_CODE")
    .then(license => console.log(license.Created))
    .catch(error => console.error(error.message));
```

You can save the result of `key.activate` or `key.getKey` in the same way as above using `Helpers.SaveAsString`. If you are using floating licenses, remember to check the machine code and renew the lease before it expires.

### Verifying ML-DSA Activation Files

To verify a downloaded ML-DSA activation file (up to 8 MiB), you can use `LicenseServerMlDsa.verifyActivationFile(path, publicKey, productId, licenseKey)`. If you already have the contents of the file, pass the JSON string to `LicenseServerMlDsa.verifyLicense` instead.
