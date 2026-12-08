const { createCipheriv, createPublicKey, encapsulate, randomBytes } = require('node:crypto');

const dataFormat = 'MLKem768Aes256GcmV1';
const maxObjectId = 9223372036854775807n;
const uuidPattern = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

function createUpload(publicKeyPem, productId, licenseKey, batchId, entries) {
    if (!Number.isInteger(productId) || productId <= 0 || productId > 2147483647 ||
        typeof licenseKey !== 'string' || !licenseKey.trim() ||
        typeof batchId !== 'string' || batchId.length !== 36 || !uuidPattern.test(batchId) || /^0+$/.test(batchId.replace(/-/g, '')) ||
        !Array.isArray(entries) || entries.length < 1 || entries.length > 1000) {
        throw new TypeError('Supply a product, license, nonzero batch UUID and 1 to 1000 entries.');
    }

    const usage = entries.map(({ dataObjectId, increment }) => {
        if ((typeof dataObjectId !== 'bigint' && !Number.isSafeInteger(dataObjectId)) ||
            dataObjectId <= 0 || dataObjectId > maxObjectId ||
            !Number.isInteger(increment) || Math.abs(increment) > 2147483647) {
            throw new RangeError('Invalid usage entry.');
        }
        // Keep 64-bit object IDs as exact JSON integers.
        return '{"dataObjectId":' + dataObjectId + ',"increment":' + increment + '}';
    });

    const publicKey = createPublicKey(publicKeyPem);
    if (publicKey.asymmetricKeyType !== 'ml-kem-768') {
        throw new TypeError('Supply an ML-KEM-768 SubjectPublicKeyInfo public key.');
    }
    const plaintext = Buffer.from('{"batchId":"' + batchId.toLowerCase() + '","entries":[' + usage.join(',') + ']}');
    let sharedKey;
    try {
        const { sharedKey: secret, ciphertext } = encapsulate(publicKey);
        sharedKey = secret;
        const nonce = randomBytes(12);
        const cipher = createCipheriv('aes-256-gcm', sharedKey, nonce, { authTagLength: 16 });
        cipher.setAAD(Buffer.from(dataFormat + '\n' + productId + '\n' + licenseKey));
        const data = Buffer.concat([ciphertext, nonce, cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
        return { ProductId: productId, Key: licenseKey, DataFormat: dataFormat, Data: data.toString('base64') };
    } finally {
        sharedKey?.fill(0);
        plaintext.fill(0);
    }
}

async function uploadValues(token, upload) {
    if (upload?.DataFormat !== dataFormat) throw new TypeError('Supply a prepared ML-KEM upload.');
    const { ProductId, Key, Data } = upload;
    const response = await fetch('https://api.cryptolens.io/api/data/UploadValuesToKey', {
        method: 'POST', redirect: 'error', signal: AbortSignal.timeout(15000),
        body: new URLSearchParams({ token, ProductId, Key, Data, DataFormat: dataFormat })
    });
    if (!response.ok) throw new Error('Offline usage upload failed.');
    return response.json();
}

module.exports = { dataFormat, createUpload, uploadValues };
