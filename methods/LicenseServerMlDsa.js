const { createHash, createPublicKey, generateKeyPairSync, randomBytes, sign, verify } = require('crypto');
const { TextDecoder } = require('util');
const fs = require('fs');

const licenseFormat = 'MLDsaV1';

async function activateHosted(token, trustedPublisherKeyPem, productId, licenseKey, machineCode = '') {
    return requestHosted('Activate', token, trustedPublisherKeyPem, productId, licenseKey, { MachineCode: machineCode });
}

async function getHostedKey(token, trustedPublisherKeyPem, productId, licenseKey) {
    return requestHosted('GetKey', token, trustedPublisherKeyPem, productId, licenseKey, {});
}

async function requestHosted(action, token, trustedPublisherKeyPem, productId, licenseKey, parameters) {
    const helpers = require('../internal/HelperMethods.js');
    const response = await helpers.CallAPI(`https://api.cryptolens.io/api/key/${action}`, {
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
    const key = createPublicKey(trustedPublicKeyPem);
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

const delegatedFormat = 'MLDsaLicenseKeysV1';
const delegatedContext = Buffer.from('DevolensDelegatedAccessTokenV1');

function beginDelegatedLogin(parentToken, machineCode, appName, expires) {
    const [tokenId] = JSON.parse(Buffer.from(parentToken, 'base64').toString('utf8'));
    if (!/^[1-9][0-9]*$/.test(String(tokenId)) || Number(tokenId) > 2147483647 ||
        typeof machineCode !== 'string' || !machineCode || typeof appName !== 'string' || !appName ||
        !Number.isInteger(expires) || expires <= 0) {
        throw new TypeError('Invalid delegated authorization settings.');
    }

    const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-44');
    const rawPublic = publicKey.export({ format: 'raw-public' });
    const authorizationToken = randomBytes(30).toString('base64');
    const approvalUrl = new URL('https://app.cryptolens.io/User/AuthorizeApp');
    approvalUrl.search = new URLSearchParams({
        Algorithm: '1', TokenId: String(tokenId), MachineCode: machineCode,
        VendorAppName: appName, Expires: String(expires), PublicKey: rawPublic.toString('base64'),
        AuthorizationToken: authorizationToken, Scope: JSON.stringify({ GetLicenseKeys: true })
    });

    let redeeming = false;
    let consumed = false;
    async function complete() {
        if (redeeming || consumed) throw new Error('This approval is being redeemed or was already used.');
        redeeming = true;
        try {
            const response = await delegatedRequest('auth/GetChallenge', parentToken, { AuthorizationToken: authorizationToken });
            if (response.result === 1 && response.message === 'The authorization request could not be found.') return null;
            if (response.result !== 0 || response.algorithm !== 1) throw new Error('Invalid ML-DSA approval challenge.');
            const challenge = decodeBase64(response.challenge);
            if (challenge.length !== 30) throw new Error('Invalid ML-DSA approval challenge.');

            const timestamp = Math.floor(Date.now() / 1000);
            const payload = Buffer.alloc(38);
            challenge.copy(payload);
            payload.writeBigInt64LE(BigInt(timestamp), 30);
            const signature = sign(null, payload, { key: privateKey, context: delegatedContext });
            const result = await delegatedRequest('auth/GetToken', parentToken, {
                AuthorizationToken: authorizationToken, Date: String(timestamp), SignedChallenge: signature.toString('base64')
            });
            if (result.result !== 0 || typeof result.token !== 'string' || !result.token) {
                throw new Error('Delegated authorization failed.');
            }
            consumed = true;
            return result.token;
        } finally {
            redeeming = false;
        }
    }

    return { approvalUrl: approvalUrl.href, complete };
}

async function delegatedRequest(endpoint, token, fields) {
    const response = await fetch('https://api.cryptolens.io/api/' + endpoint, {
        method: 'POST', redirect: 'error', signal: AbortSignal.timeout(15000),
        body: new URLSearchParams({ ...fields, token })
    });
    if (!response.ok) throw new Error('The delegated request failed.');
    return response.json();
}

function verifyDelegatedLicenses(response, trustedPublisherKeyPem, machineCode) {
    const claims = verifyEnvelope(response, trustedPublisherKeyPem, delegatedFormat);
    const now = Math.floor(Date.now() / 1000);
    if (!Number.isSafeInteger(claims.signDate) || claims.signDate < now - 300 || claims.signDate > now + 30 ||
        !Array.isArray(claims.activatedMachineCodes) || !claims.activatedMachineCodes.every(code => typeof code === 'string') ||
        (claims.activatedMachineCodes.length && !claims.activatedMachineCodes.includes(machineCode)) ||
        !Array.isArray(claims.licenses) || !claims.licenses.every(license => license &&
            Number.isInteger(license.ProductId) && license.ProductId > 0 &&
            typeof license.Key === 'string' && license.Key.trim())) {
        throw new Error('Invalid or unauthorized signed license collection.');
    }
    return claims.licenses;
}

async function getDelegatedLicenses(token, trustedPublisherKeyPem, machineCode) {
    const response = await delegatedRequest('user/GetLicenseKeys', token, { MachineCode: machineCode, LicenseFormat: licenseFormat });
    return verifyDelegatedLicenses(response, trustedPublisherKeyPem, machineCode);
}

module.exports = {
    licenseFormat, verifyLicense, verifyActivationFile, activateHosted, getHostedKey,
    beginDelegatedLogin, getDelegatedLicenses, verifyDelegatedLicenses
};
