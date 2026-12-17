const got = require("got");
module.exports = class HelperMethods {

    // Validate the RSAKeyValue XML that QuickStart exports. Buffer.from alone ignores invalid Base64.
    static GetPublicKeyParams(xml) {
        const match = typeof xml === 'string' && /^\s*<RSAKeyValue>\s*<Modulus>([^<]+)<\/Modulus>\s*<Exponent>([^<]+)<\/Exponent>\s*<\/RSAKeyValue>\s*$/.exec(xml);
        if (!match) throw new TypeError('Invalid RSA public key. Copy the full RSA XML from QuickStart.');

        function decode(value) {
            const text = value.replace(/\s/g, '');
            const bytes = Buffer.from(text, 'base64');
            if (!bytes.length || bytes.toString('base64') !== text) {
                throw new TypeError('Invalid RSA public key encoding.');
            }
            return bytes;
        }

        const modulus = decode(match[1]);
        const exponent = decode(match[2]);
        const oddModulus = modulus[modulus.length - 1] % 2 === 1;
        const exponentValue = exponent.length <= 4 ? exponent.readUIntBE(0, exponent.length) : 0;
        if (modulus.length < 64 || !modulus[0] || !oddModulus || exponentValue < 3 || exponentValue % 2 === 0) {
            throw new TypeError('Invalid RSA public key parameters.');
        }

        return { modulus, exponent };
    }

    static ReadRsaPublicKey(publicKey) {
        const NodeRSA = require('node-rsa');
        if (publicKey instanceof NodeRSA) return publicKey;

        const { modulus, exponent } = this.GetPublicKeyParams(publicKey);
        const key = new NodeRSA();
        key.importKey({ n: modulus, e: exponent }, 'components-public');
        return key;
    }

    static VerifySignature(response, publicKey) {
        const key = this.ReadRsaPublicKey(publicKey);
        const payload = Buffer.from(this.GetValueCaseInsensitive(response, 'licenseKey'), 'base64');
        const signature = Buffer.from(this.GetValueCaseInsensitive(response, 'signature'), 'base64');
        return key.verify(payload, signature);
    }

    static ReadRsaLicense(response, publicKey) {
        const result = this.GetValueCaseInsensitive(response, 'result');
        if (result !== undefined && result !== 0 && result !== '0') {
            throw new Error(this.GetValueCaseInsensitive(response, 'message') || 'License request failed.');
        }
        if (!this.VerifySignature(response, publicKey)) {
            throw new Error('Signature verification failed.');
        }

        const encoded = this.GetValueCaseInsensitive(response, 'licenseKey');
        const license = JSON.parse(Buffer.from(encoded, 'base64').toString('utf8'));
        license.RawResponse = response;
        return license;
    }

    static MatchesRequest(license, productId, licenseKey, { allowHiddenKey = false } = {}) {
        if (typeof productId === 'string' && /^[0-9]+$/.test(productId)) {
            productId = Number(productId);
        }

        if (!license || !Number.isSafeInteger(productId) || license.ProductId !== productId ||
            typeof licenseKey !== 'string' || !licenseKey) {
            return false;
        }

        // Restricted access tokens can hide Key in signed RSA responses. Never substitute the requested key in signed data.
        if (license.Key == null) return allowHiddenKey;
        if (typeof license.Key !== 'string') return false;

        // Match ASCII letters without changing the signed spelling or punctuation.
        const fold = value => value.replace(/[a-z]/g, letter => letter.toUpperCase());
        return fold(license.Key) === fold(licenseKey);
    }

    static CheckRequest(license, productId, licenseKey, options = {}) {
        if (this.MatchesRequest(license, productId, licenseKey, options)) {
            return license;
        }
        if (!options.allowHiddenKey && (!license || license.Key == null)) {
            throw new Error('The signed license must include Key. Check the access token and FieldsToReturn.');
        }
        throw new Error('The signed license claims do not match the request.');
    }

    static async CallAPI(url, formBody) {
        let body;
        try {
            body = await got.post(url, { form: formBody }).json();
        } catch (error) {
            if (error.name !== 'HTTPError' || !error.response) {
                throw error;
            }

            let details = error.response.body;
            if (typeof details === 'string' || Buffer.isBuffer(details)) {
                try {
                    details = JSON.parse(details);
                } catch {
                    throw error;
                }
            }

            const message = this.GetValueCaseInsensitive(details, 'message');
            if (message) throw new Error(message);
            throw error;
        }

        const result = this.GetValueCaseInsensitive(body, 'result');
        if (result === 1 || result === '1') {
            throw new Error(this.GetValueCaseInsensitive(body, 'message') || 'The request failed.');
        }
        return body;
    }

    static GetValueCaseInsensitive(obj, key) {
        for (var prop in obj) {
            if (prop.toLowerCase() === key.toLowerCase()) {
                return obj[prop];
            }
        }
        return undefined;
    }
}
