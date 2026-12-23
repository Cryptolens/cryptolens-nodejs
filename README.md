# Devolens Node.js SDK for Software Licensing

[Devolens](https://devolens.com/) (formerly Cryptolens) helps you license Node.js applications and command-line tools. The npm package is called `cryptolens`.

## Supported licensing models

- Activate a license key and check that it belongs to the current device.
- Offer a trial with `Key.CreateTrialKey` or check which features a customer can use.
- Verify a saved license offline or renew a floating license for a shared seat.

[Installation](#installation) | [Key verification](#key-verification) | [Offline verification](#offline-activation-savingloading-licenses) | [License Server](#license-server)

## Installation

```bash
npm install cryptolens@^1.1.0
```

## Quickstart

### Key Verification

Copy your product ID and a test key from the [product page](https://app.cryptolens.io/Product). Create an [access token](https://help.cryptolens.io/getting-started/access-token#how-do-i-create-an-access-token) with **Activate** permission.

For `publicKey`, you can use either your [RSA public key](https://help.cryptolens.io/getting-started/access-token#where-do-i-find-my-rsa-public-key) from QuickStart or the one-line [ML-DSA Publisher Public Key](https://help.cryptolens.io/getting-started/access-token#where-do-i-find-my-ml-dsa-publisher-public-key) from Account Security. The same code works for both. ML-DSA-44 requires Node.js 24.7 or later with ML-DSA support.

This example activates a license on the current computer and prints its creation date. If you limit the number of devices, use the same machine code each time the application starts.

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
        console.error(error.message);
    });
```

`Key.Activate` verifies the signature and product ID. It also compares the license key when the response includes `Key`. If you use field masking, keep `Key` visible. ML-DSA-44, `Key.withSigning` and `Helpers.LoadForKey` require it.

Before enabling a paid feature, [check the license](https://help.cryptolens.io/examples/key-verification#does-a-successful-api-response-mean-the-license-is-valid) for expiry and any restrictions that apply to your product.

To retrieve information about a license key without activating it, you can use `Key.GetKey(token, publicKey, productId, licenseKey)` instead. This requires the **Get Key** permission.

### Offline Activation (Saving/Loading Licenses)

If customers sometimes work offline, save the signed response after a successful activation. Add this line just before `console.log(license.Created)` in the example above.

```javascript
// After successful activation, save the signed response.
require('fs').writeFileSync('licensefile.skm', Helpers.SaveAsString(license));
```

On the next launch, read the file and verify it with the same public key, product ID and license key. Get the machine code from the current computer.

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

The final argument to `Helpers.LoadForKey` limits the age of the signed response. Here the customer needs to reconnect after 30 days, even if the license is still valid. A subscription that expires sooner still ends on its own expiry date.

If you have a [license file](https://help.cryptolens.io/examples/offline-verification#example-code-1) without a key to compare it with, use `Helpers.LoadFromString` and check the product ID yourself.

## Common use cases

- **Desktop applications.** Call `Key.Deactivate` when a customer moves their license to another computer.
- **Shared workstations.** For [floating licenses](https://help.cryptolens.io/licensing-models/floating), check the machine code and renew the lease while the application is open. Stop licensed work when the lease expires.

## Usage-based licensing and feature tracking

If your service includes 100 document conversions, store the balance in a license data object. Use the [Web API](https://help.cryptolens.io/licensing-models/usage-based) to call `Data/DecrementIntValueToKey` before each conversion. Set the lower bound to zero and start the job only if the debit succeeds.

To see which formats customers use, send a [feature event](https://help.cryptolens.io/examples/data-collection) such as `ExportPDF` with `AI/RegisterEvent` after a successful export. This is a separate API call and does not spend a credit.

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

Save the result of `key.activate` or `key.getKey` with `Helpers.SaveAsString` if you need to verify it later.

### Verifying ML-DSA Activation Files

To verify a downloaded ML-DSA activation file (up to 8 MiB), you can use `LicenseServerMlDsa.verifyActivationFile(path, publicKey, productId, licenseKey)`. If you already have the contents of the file, pass the JSON string to `LicenseServerMlDsa.verifyLicense` instead.

## Upgrading from 1.0

> If you are using RSA, you can continue using `Key.Activate`, `Key.GetKey` and `Helpers.LoadFromString` as before. The first two methods compare license keys without regard to case.

To switch to ML-DSA-44, replace your RSA public key with your ML-DSA Publisher Public Key (one-line Base64 or PEM). If you have saved the license in a file, activate it again and save the new file.

## AI-assisted integration

Use the [Devolens skills](https://help.cryptolens.io/getting-started/build-with-ai) with your coding assistant to add a license check to a Node.js startup script or handle an expired offline file. The [Devolens MCP server](https://help.cryptolens.io/getting-started/mcp) lets an assistant work with your account using the permissions you grant.
