const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');
const { Key, Helpers, LicenseServerMlDsa } = require('./main');
const methods = require('./internal/HelperMethods');

const productId = 3349;
const licenseKey = 'TEST-KEY';
const machine = 'test-device';
const now = 1765886400;

function signer(algorithm) {
    const rsa = algorithm === 'rsa';
    const pair = crypto.generateKeyPairSync(algorithm, rsa ? { modulusLength: 2048 } : {});
    const der = pair.publicKey.export({ type: 'spki', format: 'der' });
    let publicKey = der.toString('base64');
    if (rsa) {
        const { n, e } = pair.publicKey.export({ format: 'jwk' });
        const base64 = value => Buffer.from(value, 'base64url').toString('base64');
        publicKey = `<RSAKeyValue><Modulus>${base64(n)}</Modulus><Exponent>${base64(e)}</Exponent></RSAKeyValue>`;
    }

    function response(fields = {}, envelope = {}) {
        const license = { ProductId: productId, Key: licenseKey, SignDate: now, ...fields };
        const payload = rsa ? license : {
            format: 'MLDsaV1',
            algorithm: 'ML-DSA-44',
            keyId: crypto.createHash('sha256').update(der).digest('hex'),
            license,
            ...envelope
        };
        const bytes = Buffer.from(JSON.stringify(payload));
        return {
            result: 0,
            [rsa ? 'licenseKey' : 'signedPayload']: bytes.toString('base64'),
            signature: crypto.sign(rsa ? 'sha256' : null, bytes, pair.privateKey).toString('base64')
        };
    }

    return { publicKey, response, pem: pair.publicKey.export({ type: 'spki', format: 'pem' }) };
}

// Exercise the SDK's actual form encoding and error handling without a live account.
async function localServer(t) {
    const api = { status: 200 };
    const server = http.createServer(async (req, res) => {
        let data = '';
        for await (const chunk of req) data += chunk;
        api.path = req.url;
        api.form = Object.fromEntries(new URLSearchParams(data));
        res.writeHead(api.status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(api.response));
    });

    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    t.after(() => server.close());
    api.url = `http://127.0.0.1:${server.address().port}/`;
    return api;
}

const [major, minor] = process.versions.node.split('.').map(Number);
const supportsMlDsa = major > 24 || (major === 24 && minor >= 7);
for (const algorithm of ['rsa', 'ml-dsa-44']) {
    if (algorithm === 'ml-dsa-44' && !supportsMlDsa) {
        test.skip('ML-DSA-44 requires a supported Node.js build', () => {});
        continue;
    }

    const { publicKey, response, pem } = signer(algorithm);
    const wrongKey = signer(algorithm).publicKey;
    for (const action of ['Activate', 'GetKey']) {
        test(`${algorithm} ${action} verifies the response against the request`, async t => {
            const api = await localServer(t);
            // Field 1 (Key) is bit 2. A mask of 8 only allows field 2.
            const includeKey = 1 << 2;
            const hideKey = 1 << 3;
            const call = (fields = includeKey) => action === 'Activate'
                ? Key.Activate('token', publicKey, '3349', 'test-Key', machine, 'Test', fields, true, 120, 2, api.url)
                : Key.GetKey('token', publicKey, '3349', 'test-Key', fields, true, api.url);

            api.response = response();
            const license = await call();
            assert.equal(license.Key, licenseKey);
            assert.equal(api.path, '/api/key/' + action);
            assert.equal(api.form.Key, 'test-Key');
            assert.equal(api.form.FieldsToReturn, String(includeKey));
            assert.equal(api.form.Metadata, 'true');
            if (action === 'Activate') {
                assert.equal(api.form.MachineCode, machine);
                assert.equal(api.form.FriendlyName, 'Test');
                assert.equal(api.form.FloatingTimeInterval, '120');
                assert.equal(api.form.MaxOverdraft, '2');
            }
            if (algorithm === 'rsa') {
                assert.equal(api.form.Sign, 'true');
                assert.equal(api.form.SignMethod, '1');
                assert.equal(api.form.ModelVersion, '3');
            } else {
                assert.equal(api.form.LicenseFormat, 'MLDsaV1');
            }

            const saved = Helpers.SaveAsString(license);
            assert.deepEqual(JSON.parse(saved), api.response);
            assert.equal(Helpers.LoadFromString(publicKey, saved).Key, licenseKey);
            assert.equal(Helpers.LoadForKey(publicKey, saved, productId, 'test-key').Key, licenseKey);
            assert.equal(Helpers.LoadForKey(publicKey, saved, productId + 1, licenseKey), null);
            assert.equal(Helpers.LoadForKey(publicKey, saved, productId, 'testkey'), null);
            assert.equal(Helpers.LoadFromString(wrongKey, saved), null);

            for (const fields of [{ ProductId: 99 }, { Key: 'Other' }, { ProductId: undefined }]) {
                api.response = response(fields);
                await assert.rejects(call, /do not match/);
            }

            if (algorithm === 'rsa') {
                api.response = response({ Key: null });
                const restricted = await call(hideKey);
                assert.equal(api.form.FieldsToReturn, String(hideKey));
                assert.equal(restricted.Key, null);
                const stored = Helpers.SaveAsString(restricted);
                assert.equal(Helpers.LoadFromString(publicKey, stored).ProductId, productId);
                assert.equal(Helpers.LoadForKey(publicKey, stored, productId, licenseKey), null);

                api.response = response({ Key: null, ProductId: productId + 1 });
                await assert.rejects(call(hideKey), /do not match/);
                api.response = response({ Key: null });
                api.response.signature = response().signature;
                await assert.rejects(call(hideKey), /signature/i);
            } else {
                api.response = { result: 1, message: 'MLDsaV1 requires permission to return the license key.' };
                await assert.rejects(call(hideKey), /requires permission/);
                api.response = response({ Key: null });
                await assert.rejects(call, /include Key/);
            }
            api.response = response({ Key: '' });
            await assert.rejects(call, /do not match/);

            api.response = response();
            const signature = Buffer.from(api.response.signature, 'base64');
            signature[0] ^= 1;
            api.response.signature = signature.toString('base64');
            await assert.rejects(call, /signature/i);
            assert.equal(Helpers.LoadFromString(publicKey, JSON.stringify(api.response)), null);

            api.response = { result: 1, message: 'Activation limit reached' };
            await assert.rejects(call, /Activation limit reached/);
            api.response = { Result: '1', Message: 'License blocked' };
            await assert.rejects(call, /License blocked/);
            api.status = 403;
            await assert.rejects(call, /License blocked/);
        });
    }

    test(`${algorithm} configured calls retain the complete response`, async t => {
        const api = await localServer(t);
        const key = Key.withSigning({ publicKey, serverUrl: api.url });
        api.response = Object.fromEntries(Object.entries(response()).map(([k, v]) =>
            [k[0].toUpperCase() + k.slice(1), v]));
        const activated = await key.activate('token', productId, 'test-key', machine);
        const current = await key.getKey('token', productId, 'test-key');
        for (const license of [activated, current]) {
            assert.deepEqual(JSON.parse(Helpers.SaveAsString(license)), api.response);
        }
        await assert.rejects(key.getKey('token', productId, 'Other'), /do not match/);
        api.response = response({ Key: null });
        await assert.rejects(key.getKey('token', productId, licenseKey), /include Key/);
        const mismatch = algorithm === 'rsa' ? 'ml-dsa-44' : 'rsa';
        assert.throws(() => Key.withSigning({ publicKey, signatureAlgorithm: mismatch }), RangeError);
    });

    test(`${algorithm} uses elapsed time for the optional signature age limit`, t => {
        t.mock.method(Date, 'now', () => now * 1000);
        const load = SignDate => Helpers.LoadForKey(publicKey, JSON.stringify(response({ SignDate })),
            productId, licenseKey, 1);
        assert.ok(load(now - 18 * 3600));
        assert.ok(load(now - 86400));
        for (const date of [now - 86401, now + 1, null, undefined, 'invalid']) {
            assert.equal(load(date), null);
        }
        assert.equal(Helpers.LoadFromString(publicKey, 'invalid JSON'), null);
    });

    if (algorithm === 'ml-dsa-44') {
        test('ML-DSA hosted helpers accept PEM and Base64 and validate the signed envelope', async t => {
            const signed = response();
            t.mock.method(methods, 'CallAPI', async () => signed);
            const activated = await LicenseServerMlDsa.activateHosted('token', pem, productId, 'test-key', machine);
            const current = await LicenseServerMlDsa.getHostedKey('token', publicKey, productId, 'test-key');
            for (const license of [activated, current]) {
                const saved = Helpers.SaveAsString(license);
                assert.equal(LicenseServerMlDsa.verifyLicense(saved, pem, productId, 'test-key').Key, licenseKey);
            }
            for (const field of ['format', 'algorithm', 'keyId']) {
                const invalid = JSON.stringify(response({}, { [field]: 'wrong' }));
                assert.equal(Helpers.LoadFromString(publicKey, invalid), null);
            }
        });
    }
}

test('malformed RSA public keys fail before any activation or lookup request', async t => {
    const { publicKey, response } = signer('rsa');
    const transport = t.mock.method(methods, 'CallAPI', async () => response());
    for (const invalid of [
        '<RSAKeyValue/>',
        publicKey.replace('</Modulus>', '!</Modulus>'),
        publicKey.replace(/<Modulus>[^<]+/, '<Modulus>AQ=='),
        publicKey.replace(/<Exponent>[^<]+/, '<Exponent>Ag=='),
        publicKey.replace('</RSAKeyValue>', '')
    ]) {
        await assert.rejects(Key.Activate('token', invalid, productId, licenseKey, machine), /Invalid RSA/);
        await assert.rejects(Key.GetKey('token', invalid, productId, licenseKey), /Invalid RSA/);
        const key = Key.withSigning({ publicKey: invalid });
        await assert.rejects(key.activate('token', productId, licenseKey, machine), /Invalid RSA/);
        assert.equal(Helpers.LoadFromString(invalid, JSON.stringify(response())), null);
    }
    assert.equal(transport.mock.callCount(), 0);

    const formatted = publicKey.replace(/></g, '>\n  <');
    const license = await Key.Activate('token', formatted, productId, licenseKey, machine);
    assert.equal(license.Key, licenseKey);
    assert.equal(transport.mock.callCount(), 1);
});

test('device checks ignore hidden machines and distinguish floating seats from overdrafts', () => {
    const check = (Mid, floating, overdraft) =>
        Helpers.IsOnRightMachineCustom({ ActivatedMachines: [null, {}, { Mid }] }, machine, floating, overdraft);
    assert.ok(check(machine));
    assert.ok(check('floating:' + machine, true));
    assert.ok(check('floating-overdraft:' + machine, true, true));
    assert.equal(check('floating-overdraft:' + machine, true, false), false);
    assert.equal(check('ordinary:' + machine, true, true), false);
    assert.equal(check(null, true, true), false);
    assert.equal(Helpers.IsOnRightMachineCustom({ ActivatedMachines: null }, machine), false);
});
