const { createHash, createPublicKey, verify } = require('crypto');
const { TextDecoder } = require('util');

const licenseFormat = 'MLDsaV1';

// Verify the signature before exposing claims. Apply machine, expiry and lease policy separately.
function verifyLicense(responseJson, trustedPublicKeyPem, productId, licenseKey) {
    const response = JSON.parse(responseJson);
    if (response.result !== 0 || !response.signedPayload || !response.signature) {
        throw new Error(response.message || 'The response does not contain an ML-DSA license.');
    }

    const payload = decodeBase64(response.signedPayload);
    const signature = decodeBase64(response.signature);
    const key = createPublicKey(trustedPublicKeyPem);
    if (key.asymmetricKeyType !== 'ml-dsa-44' || !verify(null, payload, key, signature)) {
        throw new Error('The ML-DSA signature is invalid.');
    }

    const keyId = createHash('sha256').update(key.export({ type: 'spki', format: 'der' })).digest('hex');
    const signed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(payload));
    const claims = signed.license;
    if (signed.format !== licenseFormat || signed.algorithm !== 'ML-DSA-44' || signed.keyId !== keyId ||
        !claims || !Number.isInteger(claims.ProductId) || claims.ProductId !== productId ||
        typeof claims.Key !== 'string' || claims.Key !== licenseKey) {
        throw new Error('The signed license claims do not match the request.');
    }
    return claims;
}

function decodeBase64(value) {
    if (typeof value !== 'string' || !value) {
        throw new Error('Invalid Base64 in ML-DSA license.');
    }
    const bytes = Buffer.from(value, 'base64');
    if (bytes.toString('base64') !== value) {
        throw new Error('Invalid Base64 in ML-DSA license.');
    }
    return bytes;
}

module.exports = { licenseFormat, verifyLicense };
