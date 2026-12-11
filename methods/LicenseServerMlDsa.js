const { createHash, createPublicKey, verify } = require('crypto');
const { TextDecoder } = require('util');
const fs = require('fs');

const licenseFormat = 'MLDsaV1';

async function activateHosted(token, trustedPublisherKeyPem, productId, licenseKey, machineCode = '') {
    return requestHosted('Activate', token, trustedPublisherKeyPem, productId, licenseKey, { MachineCode: machineCode });
}

async function getHostedKey(token, trustedPublisherKeyPem, productId, licenseKey) {
    return requestHosted('GetKey', token, trustedPublisherKeyPem, productId, licenseKey, {});
}

async function requestHosted(action, token, trustedPublisherKeyPem, productId, licenseKey, parameters,
    serverUrl = 'https://api.cryptolens.io') {
    const helpers = require('../internal/HelperMethods.js');
    const response = await helpers.CallAPI(`${serverUrl}/api/key/${action}`, {
        ...parameters,
        token,
        ProductId: productId,
        Key: licenseKey,
        LicenseFormat: licenseFormat
    });
    return verifyLicense(JSON.stringify(response), trustedPublisherKeyPem, productId, licenseKey);
}

// Verify the signature before exposing claims. Apply machine, expiry and lease policy separately.
function verifyLicense(responseJson, trustedPublicKeyPem, productId, licenseKey) {
    const signed = verifyEnvelope(JSON.parse(responseJson), trustedPublicKeyPem, licenseFormat);
    const claims = signed.license;
    if (!claims || !Number.isInteger(claims.ProductId) || claims.ProductId !== productId ||
        typeof claims.Key !== 'string' || claims.Key !== licenseKey) {
        throw new Error('The signed license claims do not match the request.');
    }
    return claims;
}

function verifyEnvelope(response, trustedPublicKeyPem, format) {
    if (response.result !== 0 || !response.signedPayload || !response.signature) {
        throw new Error(response.message || 'The response does not contain an ML-DSA license.');
    }

    const payload = decodeBase64(response.signedPayload);
    const signature = decodeBase64(response.signature);
    const textKey = typeof trustedPublicKeyPem === 'string' || Buffer.isBuffer(trustedPublicKeyPem)
        ? trustedPublicKeyPem.toString().trim() : null;
    const key = textKey !== null && !textKey.includes('-----BEGIN ')
        ? createPublicKey({ key: decodeBase64(textKey), type: 'spki', format: 'der' })
        : createPublicKey(trustedPublicKeyPem);
    if (key.asymmetricKeyType !== 'ml-dsa-44' || !verify(null, payload, key, signature)) {
        throw new Error('The ML-DSA signature is invalid.');
    }

    const keyId = createHash('sha256').update(key.export({ type: 'spki', format: 'der' })).digest('hex');
    const signed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(payload));
    if (signed.format !== format || signed.algorithm !== 'ML-DSA-44' || signed.keyId !== keyId) {
        throw new Error('The signed ML-DSA format or key identifier is invalid.');
    }
    return signed;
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

// Read a hosted .skm file and verify it with the trusted publisher key.
function verifyActivationFile(path, trustedPublisherKeyPem, productId, licenseKey) {
    const fd = fs.openSync(path, 'r');
    try {
        const { size } = fs.fstatSync(fd);
        if (size > 8 * 1024 * 1024) {
            throw new Error('The activation file exceeds 8 MiB.');
        }

        const bytes = Buffer.alloc(size + 1);
        let offset = 0;
        while (offset < bytes.length) {
            const count = fs.readSync(fd, bytes, offset, bytes.length - offset, null);
            if (count === 0) {
                break;
            }
            offset += count;
        }
        if (offset !== size) {
            throw new Error('The activation file changed while it was being read.');
        }

        const json = new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, offset));
        return verifyLicense(json, trustedPublisherKeyPem, productId, licenseKey);
    } finally {
        fs.closeSync(fd);
    }
}

module.exports = {
    licenseFormat, verifyLicense, verifyActivationFile, activateHosted, getHostedKey, requestHosted
};
