import { assert } from 'chai';
import {
    decrypt, decryptRSA,
    encrypt, encryptRSA,
    generateAesKey,
    generateECDSAPrivateKey, generateRSAKeyPair,
    getFuncSig,
    prepareIT, prepareIT256, prepareMessage,
    signIT, verifySignatures,
    writeBigUInt256BE, extractSignatureComponents,
    signEIP712, buildOnboardUserTypedData, buildEncryptToUserTypedData, buildTransientInsertPermissionTypedData,
    buildBurnNoteTypedData, buildValidateCiphertextTypedData, MAX_PLAINTEXT_BIT_SIZE, recoverAddressFromEIP712Signature,
    buildEncryptToUserResultTypedData, eip712SignedMessage
} from './crypto.mjs';

import { writeAesKey, loadAesKey } from './utils.mjs';

import { BLOCK_SIZE, ADDRESS_SIZE, HEX_BASE, CT_SIZE, KEY_SIZE, SIGNATURE_SIZE } from './crypto.mjs';
// Where the shared vectors live, relative to this file, so the tests pass from any working directory.
const VECTORS_PATH = new URL('../testVectors/signerCounting.json', import.meta.url);
const GRANT_VECTOR_PATH = new URL('../testVectors/transientInsertGrant.json', import.meta.url);
const RESULT_VECTOR_PATH = new URL('../testVectors/encryptToUserResult.json', import.meta.url);
const VALIDATE_CIPHERTEXT_VECTOR_PATH = new URL('../testVectors/validateCiphertext.json', import.meta.url);
// secp256k1 recovery ids are 0/1 on the wire and 27/28 in ecsign's return.
const V_OFFSET = 27;
import fs from 'fs';
import crypto from 'crypto';
import ethereumjsUtil, {hashPersonalMessage} from 'ethereumjs-util';
import {ethers} from "ethers";

function uint8ArrayToBigInt(uint8Array) {
    let value = BigInt(0);
    for (let i = 0; i < uint8Array.length; i++) {
        value = (value << 8n) | BigInt(uint8Array[i]);
    }
    return value;
}

describe('Crypto Tests', () => {

    // Test case for encrypt and decrypt
    it('should encrypt and decrypt successfully', () => {
        // Arrange
        const plaintextInteger = 100;
        const plaintextBuffer = Buffer.alloc(1);
        plaintextBuffer.writeUInt8(plaintextInteger);

        // Act
        const key = generateAesKey();

        const { ciphertext, r } = encrypt(key, plaintextBuffer);

        const decryptedBuffer = decrypt(key, r, ciphertext);

        // Write Buffer to file to later check in Go
        fs.writeFileSync("test_jsEncryption.txt", key.toString('hex') + "\n" + ciphertext.toString('hex') + "\n" + r.toString('hex'));

        const decryptedInteger =  uint8ArrayToBigInt(decryptedBuffer)

        // Assert
        assert.strictEqual(decryptedInteger, BigInt(plaintextInteger));
    });

    // Test case for load and write AES key
    it('should load and write AES key successfully', () => {
        // Arrange
        const key = generateAesKey();

        // Act
        writeAesKey('key.txt', key);
        const loadedKey = loadAesKey('key.txt');

        // Assert
        assert.deepStrictEqual(loadedKey, key);

        // Delete the key file
        fs.unlinkSync('key.txt', (err) => {
            if (err) {
                console.error('Error deleting file:', err);
            } 
        });
    });

    // Test case for invalid plaintext size
    it('should throw error for invalid plaintext size', () => {
        // Arrange
        const key = generateAesKey();
        const plaintextBuffer = Buffer.alloc(20); // Bigger than 128 bits

        // Act and Assert
        assert.throws(() => encrypt(key, plaintextBuffer), RangeError);
        
    });

    // Test case for invalid ciphertext size
    it('should throw error for invalid ciphertext size', () => {
        // Arrange
        const key = generateAesKey();
        const ciphertext = Buffer.from([0x01, 0x02, 0x03]); // Smaller than 128 bits
        const r = Buffer.alloc(BLOCK_SIZE);

        // Act and Assert
        assert.throws(() => decrypt(key, r, ciphertext), RangeError);
    });

    // Test case for invalid random size
    it('should throw error for invalid random size', () => {
        // Arrange
        const key = generateAesKey();
        const r = Buffer.from([0x01, 0x02, 0x03]); // Smaller than 128 bits
        const ciphertext = Buffer.alloc(BLOCK_SIZE);

        // Act and Assert
        assert.throws(() => decrypt(key, r, ciphertext), RangeError);
    });

    // Test case for invalid key size
    it('should throw error for invalid key size', () => {
        // Arrange
        const key = Buffer.from([0x01, 0x02, 0x03]); // Smaller than 128 bits

        // Act and Assert
        // Test invalid key size when writing key
        assert.throws(() => writeAesKey('key.txt', key), RangeError);

        // Test invalid key size when encrypting
        const plaintextBuffer = Buffer.alloc(BLOCK_SIZE);
        assert.throws(() => encrypt(key, plaintextBuffer), RangeError);

        // Test invalid key size when decrypting
        const ciphertext = Buffer.alloc(BLOCK_SIZE);
        const r = Buffer.alloc(BLOCK_SIZE);
        assert.throws(() => decrypt(key, r, ciphertext), RangeError);
    });

    // Test case for verify signature
    it('should sign and verify the signature', () => {
        // Arrange
        // Simulate the generation of random bytes
        const sender = crypto.randomBytes(ADDRESS_SIZE);
        const addr = crypto.randomBytes(ADDRESS_SIZE);
        let key = generateECDSAPrivateKey();
        
        // Create a ciphertext
        const plaintextBuffer = Buffer.alloc(1);
        plaintextBuffer.writeUInt8(100);
        const aeskey = generateAesKey();
        const { ciphertext, r } = encrypt(aeskey, plaintextBuffer);
        let ct = Buffer.concat([ciphertext, r]);

        // Act
        // Generate the signature
        const signatureBytes = signIT(sender, addr, ct, key);

        const publicKey = ethereumjsUtil.privateToPublic(key);
        const signerAddress = ethereumjsUtil.toChecksumAddress('0x' + ethereumjsUtil.pubToAddress(publicKey).toString('hex'));
        const message = Buffer.concat([sender, addr, ct]);
        const verified = verifySignatures(message, [signatureBytes], [signerAddress]);

        // Assert
        assert.strictEqual(verified, true);
    });

    // Test case for verify signature
    it('should sign and verify the EIP191 signature', () => {
        // Arrange
        // Simulate the generation of random bytes
        const sender = crypto.randomBytes(ADDRESS_SIZE);
        const addr = crypto.randomBytes(ADDRESS_SIZE);
        let key = generateECDSAPrivateKey();

        // Create a ciphertext
        const plaintextBuffer = Buffer.alloc(1);
        plaintextBuffer.writeUInt8(100);
        const aeskey = generateAesKey();
        const { ciphertext, r } = encrypt(aeskey, plaintextBuffer);
        let ct = Buffer.concat([ciphertext, r]);

        // Act
        // Generate the signature
        const signatureBytes = signIT(sender, addr, ct, key, true);

        const {rBytes, sBytes, vByte} = extractSignatureComponents(signatureBytes);

        // Verify the signature
        const expectedPublicKey = ethereumjsUtil.privateToPublic(key);
        const expectedAddress = ethereumjsUtil.toChecksumAddress('0x' + expectedPublicKey.toString('hex'));

        const message = Buffer.concat([sender, addr, ct]);
        const hash = hashPersonalMessage(message);

        // Recover the public key from the signature
        const publicKey = ethereumjsUtil.ecrecover(hash, vByte, rBytes, sBytes);
        // Derive the Ethereum address from the recovered public key
        const address = ethereumjsUtil.toChecksumAddress('0x' + publicKey.toString('hex'));

        // Compare the derived address with the expected signer's address
        const isVerified = address === expectedAddress;

        // Assert
        assert.strictEqual(isVerified, true);
    });

    it('should sign and recover the EIP712 onboard signature', async () => {
        const { publicKey } = generateRSAKeyPair();
        const key = generateECDSAPrivateKey();
        const wallet = new ethers.Wallet(ethers.hexlify(key));
        const address = Buffer.from(wallet.address.slice(2), 'hex');

        const typedData = buildOnboardUserTypedData(publicKey, address, 0);
        const signature = await signEIP712(typedData, key);
        const recoveredAddress = recoverAddressFromEIP712Signature(typedData, signature);

        assert.strictEqual(recoveredAddress.toLowerCase(), wallet.address.toLowerCase());

        // A tampered payload must recover a DIFFERENT address, proving the
        // EIP-712 encoding is exercised, not just the signature primitive.
        const tamperedAddress = structuredClone(typedData);
        tamperedAddress.message.address = ethers.ZeroAddress;
        assert.notStrictEqual(
            recoverAddressFromEIP712Signature(tamperedAddress, signature).toLowerCase(),
            wallet.address.toLowerCase(),
        );

        const tamperedChainId = structuredClone(typedData);
        tamperedChainId.domain.chainId += 1;
        assert.notStrictEqual(
            recoverAddressFromEIP712Signature(tamperedChainId, signature).toLowerCase(),
            wallet.address.toLowerCase(),
        );
    });


    // The builders whose tests are not bound to a vector refuse the same chain ids as the others
    it('should refuse a chain id that names no chain in every typed-data builder', () => {
        const chainId = 421614;
        const address = Buffer.alloc(ADDRESS_SIZE, 0x66);
        const word = Buffer.alloc(32, 0x11);
        const { publicKey } = generateRSAKeyPair();
        const builders = {
            'encrypt to user': (chain) => buildEncryptToUserTypedData([word], null, chain),
            'transient insert': (chain) => buildTransientInsertPermissionTypedData(0n, address, address, chain, address),
            'burn note': (chain) => buildBurnNoteTypedData(word, Buffer.alloc(64, 0x12), 0n, address, address, chain),
            'validate ciphertext': (chain) => buildValidateCiphertextTypedData(word, 1, address, address, address, chain),
        };
        for (const [name, build] of Object.entries(builders)) {
            assert.strictEqual(build(chainId).domain.chainId, chainId, name);
            for (const badChainId of [undefined, null, String(chainId), -1, 1.5, NaN, Number.MAX_SAFE_INTEGER + 1]) {
                assert.throws(() => build(badChainId), /chainId must be/, `${name} with ${String(badChainId)}`);
            }
        }

        // Onboarding names no chain: chain 0 is the default and the only chain id accepted
        assert.strictEqual(buildOnboardUserTypedData(publicKey, address).domain.chainId, 0);
        assert.strictEqual(buildOnboardUserTypedData(publicKey, address, 0).domain.chainId, 0);
        for (const badChainId of [chainId, null, '0', -1, 1.5, NaN, Number.MAX_SAFE_INTEGER + 1]) {
            assert.throws(() => buildOnboardUserTypedData(publicKey, address, badChainId), /chainId must be/, String(badChainId));
        }
    });

    it('should refuse an empty RSA key in the onboard-user typed data', () => {
        const address = Buffer.alloc(20, 0x44);
        assert.doesNotThrow(() => buildOnboardUserTypedData(Buffer.alloc(48, 0x33), address));
        for (const emptyKey of [Buffer.alloc(0), new Uint8Array(0), '0x']) {
            assert.throws(() => buildOnboardUserTypedData(emptyKey, address), /rsaPublicKey must not be empty/);
        }
    });

    it('should sign and recover the EIP712 encrypt-to-user signature', async () => {
        const key = generateECDSAPrivateKey();
        const wallet = new ethers.Wallet(ethers.hexlify(key));
        const handle = Buffer.from('81ff8a56f19f4ffd576e57a01f3c0f256de80517a4e4385470d1c33fe7804fe7', 'hex');

        const typedData = buildEncryptToUserTypedData([handle], null, 11155111);
        const signature = await signEIP712(typedData, key);
        const recoveredAddress = recoverAddressFromEIP712Signature(typedData, signature);

        assert.strictEqual(recoveredAddress.toLowerCase(), wallet.address.toLowerCase());

        // Tampering owner or a handle must change the recovered address.
        const tamperedOwner = structuredClone(typedData);
        tamperedOwner.message.owner = wallet.address;
        assert.notStrictEqual(
            recoverAddressFromEIP712Signature(tamperedOwner, signature).toLowerCase(),
            wallet.address.toLowerCase(),
        );

        const tamperedHandle = structuredClone(typedData);
        tamperedHandle.message.handles[0] = '0x' + '00'.repeat(32);
        assert.notStrictEqual(
            recoverAddressFromEIP712Signature(tamperedHandle, signature).toLowerCase(),
            wallet.address.toLowerCase(),
        );
    });

    // The evaluators' signature over an encrypt-to-user reply. The shared vector is the one the ts/ and python/
    // suites read: two handles, a user, a ciphertext of each width. All of them must produce the same digest.
    it('should build the encrypt-to-user result the evaluators sign', () => {
        const v = JSON.parse(fs.readFileSync(RESULT_VECTOR_PATH, 'utf8'));
        const fromHex = (value) => Buffer.from(value.slice(2), 'hex');
        const handles = v.handles.map(fromHex);
        const user = fromHex(v.user);
        const ciphertexts = v.ciphertexts.map(fromHex);
        const chainId = v.chainId;
        // The signed message is 0x19 0x01, then the domain separator, then the struct hash
        const expectedMessage = '1901' + v.domainSeparator.slice(2) + v.structHash.slice(2);
        const expectedDigest = v.digest.slice(2);

        const message = eip712SignedMessage(buildEncryptToUserResultTypedData(handles, user, ciphertexts, chainId));
        assert.strictEqual(message.toString('hex'), expectedMessage);
        assert.strictEqual(ethereumjsUtil.keccak256(message).toString('hex'), expectedDigest);

        // The evaluators sign keccak256 of the message, which is what verifySignatures recovers the signers
        // from: one evaluator, with its operator and Soda instances.
        const privkeys = [Buffer.alloc(KEY_SIZE, 1), Buffer.alloc(KEY_SIZE, 2)];
        const signers = privkeys.map((key) => ethereumjsUtil.toChecksumAddress(
            '0x' + ethereumjsUtil.pubToAddress(ethereumjsUtil.privateToPublic(key)).toString('hex')));
        const componentSize = (SIGNATURE_SIZE - 1) / 2;
        const signatures = privkeys.map((key) => {
            const s = ethereumjsUtil.ecsign(ethereumjsUtil.keccak256(message), key);
            return Buffer.concat([ethereumjsUtil.setLengthLeft(s.r, componentSize),
                                  ethereumjsUtil.setLengthLeft(s.s, componentSize),
                                  Buffer.from([s.v - V_OFFSET])]);
        });
        assert.isTrue(verifySignatures(message, signatures, signers, 1, 1));

        // The same signatures do not verify for another user, another chain, another ciphertext, or the
        // handles and ciphertexts outside the typed data.
        const otherUser = buildEncryptToUserResultTypedData(handles, Buffer.alloc(ADDRESS_SIZE, 0x77), ciphertexts, chainId);
        const otherChain = buildEncryptToUserResultTypedData(handles, user, ciphertexts, chainId + 1);
        const otherCiphertext = buildEncryptToUserResultTypedData(handles, user, [ciphertexts[0], Buffer.alloc(CT_SIZE, 0xcc)], chainId);
        for (const other of [otherUser, otherChain, otherCiphertext]) {
            assert.isFalse(verifySignatures(eip712SignedMessage(other), signatures, signers, 1, 1));
        }
        assert.isFalse(verifySignatures(Buffer.concat([...handles, ...ciphertexts]), signatures, signers, 1, 1));

        // Splitting the same ciphertext bytes differently between the handles is a different message
        const resplit = buildEncryptToUserResultTypedData(
            handles, user, [Buffer.concat([Buffer.alloc(CT_SIZE, 0xaa), Buffer.alloc(CT_SIZE, 0xbb)]), Buffer.alloc(CT_SIZE, 0xbb)], chainId);
        assert.isFalse(eip712SignedMessage(resplit).equals(message));

        assert.throws(() => buildEncryptToUserResultTypedData(handles, user, ciphertexts.slice(0, 1), chainId));
        assert.throws(() => buildEncryptToUserResultTypedData(handles, user, [ciphertexts[0], Buffer.alloc(CT_SIZE + 1, 0xbb)], chainId));
        assert.throws(() => buildEncryptToUserResultTypedData([Buffer.alloc(31, 0x11), handles[1]], user, ciphertexts, chainId));
        assert.throws(() => buildEncryptToUserResultTypedData(handles, Buffer.alloc(ADDRESS_SIZE + 1, 0x66), ciphertexts, chainId));

        // A chain that is missing or not a number is refused when the typed data is built
        for (const badChainId of [undefined, null, '421614', -1, 1.5, NaN, Number.MAX_SAFE_INTEGER + 1]) {
            assert.throws(() => buildEncryptToUserResultTypedData(handles, user, ciphertexts, badChainId), /chainId/);
        }
    });

    it('should sign and recover the EIP712 transient insert grant signature', async () => {
        const key = generateECDSAPrivateKey();
        const wallet = new ethers.Wallet(ethers.hexlify(key));
        const token = ethers.Wallet.createRandom().address;
        const acl = ethers.Wallet.createRandom().address;

        const typedData = buildTransientInsertPermissionTypedData(7n, wallet.address, token, 421614, acl);
        const signature = await signEIP712(typedData, key);
        const recoveredAddress = recoverAddressFromEIP712Signature(typedData, signature);

        assert.strictEqual(recoveredAddress.toLowerCase(), wallet.address.toLowerCase());
        assert.strictEqual(typedData.message.nonce, '7');

        // Every signed field and both domain bindings must change the recovered address.
        const tamperedNonce = structuredClone(typedData);
        tamperedNonce.message.nonce = '8';
        assert.notStrictEqual(
            recoverAddressFromEIP712Signature(tamperedNonce, signature).toLowerCase(),
            wallet.address.toLowerCase(),
        );

        const tamperedUser = structuredClone(typedData);
        tamperedUser.message.user = ethers.ZeroAddress;
        assert.notStrictEqual(
            recoverAddressFromEIP712Signature(tamperedUser, signature).toLowerCase(),
            wallet.address.toLowerCase(),
        );

        const tamperedContract = structuredClone(typedData);
        tamperedContract.message.contract = acl;
        assert.notStrictEqual(
            recoverAddressFromEIP712Signature(tamperedContract, signature).toLowerCase(),
            wallet.address.toLowerCase(),
        );

        const tamperedVerifyingContract = structuredClone(typedData);
        tamperedVerifyingContract.domain.verifyingContract = token;
        assert.notStrictEqual(
            recoverAddressFromEIP712Signature(tamperedVerifyingContract, signature).toLowerCase(),
            wallet.address.toLowerCase(),
        );

        const tamperedChainId = structuredClone(typedData);
        tamperedChainId.domain.chainId += 1;
        assert.notStrictEqual(
            recoverAddressFromEIP712Signature(tamperedChainId, signature).toLowerCase(),
            wallet.address.toLowerCase(),
        );

        assert.throws(() => buildTransientInsertPermissionTypedData(-1, wallet.address, token, 421614, acl));
        // A number above MAX_SAFE_INTEGER is rounded before BigInt sees it; the same value is fine as a bigint or string.
        assert.throws(() => buildTransientInsertPermissionTypedData(2 ** 53 + 1, wallet.address, token, 421614, acl));
        assert.strictEqual(
            buildTransientInsertPermissionTypedData(2n ** 53n + 1n, wallet.address, token, 421614, acl).message.nonce,
            '9007199254740993',
        );
        assert.strictEqual(
            buildTransientInsertPermissionTypedData('9007199254740993', wallet.address, token, 421614, acl).message.nonce,
            '9007199254740993',
        );
        // BigInt('') and BigInt(' ') are 0n; a missing nonce must not become a grant for nonce zero.
        assert.throws(() => buildTransientInsertPermissionTypedData('', wallet.address, token, 421614, acl));
        assert.throws(() => buildTransientInsertPermissionTypedData(' ', wallet.address, token, 421614, acl));
    });

    it('should agree with the shared transient insert grant vector', () => {
        // Pins the digest GCACL hashes on-chain; the Python suite reads the same file, so a field-order or
        // domain-type slip in one language fails here instead of only on-chain.
        const v = JSON.parse(fs.readFileSync(GRANT_VECTOR_PATH, 'utf8'));
        const key = Buffer.alloc(KEY_SIZE, v.signerKeyByte);
        const wallet = new ethers.Wallet(ethers.hexlify(key));
        assert.strictEqual(wallet.address, v.user);

        const typedData = buildTransientInsertPermissionTypedData(v.nonce, v.user, v.contract, v.chainId, v.verifyingContract);
        const messageTypes = { [typedData.primaryType]: typedData.types[typedData.primaryType] };
        const encoder = ethers.TypedDataEncoder.from(messageTypes);
        assert.strictEqual(encoder.encodeType(typedData.primaryType), v.typeString);
        assert.strictEqual(ethers.TypedDataEncoder.hashDomain(typedData.domain), v.domainSeparator);
        assert.strictEqual(encoder.hash(typedData.message), v.structHash);
        assert.strictEqual(ethers.TypedDataEncoder.hash(typedData.domain, messageTypes, typedData.message), v.digest);
    });

    it('should sign and recover the EIP712 burn-note signature', async () => {
        const key = generateECDSAPrivateKey();
        const wallet = new ethers.Wallet(ethers.hexlify(key));
        const user = Buffer.from(wallet.address.slice(2), 'hex');
        const xCiphertext = Buffer.alloc(32, 0x11);
        const qCiphertext = Buffer.alloc(64, 0x12);
        const y = 0x44444444444444444444444444444444n;
        const token = Buffer.alloc(20, 0x22);

        const typedData = buildBurnNoteTypedData(xCiphertext, qCiphertext, y, token, user, 421614);
        const signature = await signEIP712(typedData, key);
        assert.strictEqual(recoverAddressFromEIP712Signature(typedData, signature).toLowerCase(), wallet.address.toLowerCase());

        // Tampering the user or the note must change the recovered address.
        const tamperedUser = structuredClone(typedData);
        tamperedUser.message.user = ethers.getAddress(ethers.hexlify(token));
        assert.notStrictEqual(
            recoverAddressFromEIP712Signature(tamperedUser, signature).toLowerCase(),
            wallet.address.toLowerCase(),
        );
        const tamperedY = structuredClone(typedData);
        tamperedY.message.y = y + 1n;
        assert.notStrictEqual(
            recoverAddressFromEIP712Signature(tamperedY, signature).toLowerCase(),
            wallet.address.toLowerCase(),
        );

        // The same inputs hash the same in every SDK: this digest is pinned in the Python and TS tests too.
        const fixed = buildBurnNoteTypedData(xCiphertext, qCiphertext, y, token, Buffer.alloc(20, 0x66), 421614);
        const digest = ethers.TypedDataEncoder.hash(fixed.domain, { BurnNote: fixed.types.BurnNote }, fixed.message);
        assert.strictEqual(digest, '0x3c77efbef2bf64c81279588f141b16f76e6bb2bf3814617b80231d6edcde9f29');

        // Sizes and types are checked
        // x is not 32 bytes
        assert.throws(() => buildBurnNoteTypedData(xCiphertext.subarray(1), qCiphertext, y, token, user, 421614));
        // q is not 64 bytes
        assert.throws(() => buildBurnNoteTypedData(xCiphertext, qCiphertext.subarray(1), y, token, user, 421614));
        // y is above the uint128 range
        assert.throws(() => buildBurnNoteTypedData(xCiphertext, qCiphertext, 1n << 128n, token, user, 421614));
        // y is negative
        assert.throws(() => buildBurnNoteTypedData(xCiphertext, qCiphertext, -1n, token, user, 421614));
        // y is a number, which would have been rounded above 2^53 before the call
        assert.throws(() => buildBurnNoteTypedData(xCiphertext, qCiphertext, 1, token, user, 421614));
        // the token is not 20 bytes
        assert.throws(() => buildBurnNoteTypedData(xCiphertext, qCiphertext, y, token.subarray(1), user, 421614));
    });

    it('should sign and recover the EIP712 validate-ciphertext signature', async () => {
        const key = generateECDSAPrivateKey();
        const wallet = new ethers.Wallet(ethers.hexlify(key));
        const signer = Buffer.from(wallet.address.slice(2), 'hex');
        const ciphertext = Buffer.alloc(CT_SIZE, 0x11);
        const bitSize = 64;
        const account = Buffer.alloc(ADDRESS_SIZE, 0x22);
        const app = Buffer.alloc(ADDRESS_SIZE, 0x66);

        const typedData = buildValidateCiphertextTypedData(ciphertext, bitSize, signer, account, app, 421614);
        const signature = await signEIP712(typedData, key);
        assert.strictEqual(recoverAddressFromEIP712Signature(typedData, signature).toLowerCase(), wallet.address.toLowerCase());

        // Tampering any signed field must change the recovered address.
        const tamperedValues = {
            ciphertext: ethers.hexlify(Buffer.alloc(CT_SIZE, 0x12)),
            bitSize: 32,
            signer: typedData.message.account,
            account: typedData.message.app,
            app: typedData.message.account,
        };
        for (const [field, value] of Object.entries(tamperedValues)) {
            const tampered = structuredClone(typedData);
            tampered.message[field] = value;
            assert.notStrictEqual(
                recoverAddressFromEIP712Signature(tampered, signature).toLowerCase(),
                wallet.address.toLowerCase(),
                `tampered ${field}`,
            );
        }

        // The shared vectors are the ones the ts/ and python/ suites read. All of them must produce the same
        // digests, for a ciphertext of one block and for the two blocks of a 256-bit value.
        const v = JSON.parse(fs.readFileSync(VALIDATE_CIPHERTEXT_VECTOR_PATH, 'utf8'));
        const fromHex = (value) => Buffer.from(value.slice(2), 'hex');
        for (const c of v.cases) {
            const message = eip712SignedMessage(buildValidateCiphertextTypedData(
                fromHex(c.ciphertext), c.bitSize, fromHex(v.signer), fromHex(v.account), fromHex(v.app), v.chainId));
            // The signed message is 0x19 0x01, then the domain separator, then the struct hash
            assert.strictEqual(message.toString('hex'), '1901' + v.domainSeparator.slice(2) + c.structHash.slice(2));
            assert.strictEqual(ethereumjsUtil.keccak256(message).toString('hex'), c.digest.slice(2));
        }

        const twoBlocks = Buffer.alloc(2 * CT_SIZE, 0x11);
        // A 128-bit value, the largest below 256 bits, takes one block and not two
        buildValidateCiphertextTypedData(ciphertext, 128, signer, account, app, 421614);
        assert.throws(() => buildValidateCiphertextTypedData(twoBlocks, 128, signer, account, app, 421614));

        // Sizes and types are checked
        // the ciphertext is not 32 bytes
        assert.throws(() => buildValidateCiphertextTypedData(ciphertext.subarray(1), bitSize, signer, account, app, 421614));
        // two blocks for a value that is not 256 bits
        assert.throws(() => buildValidateCiphertextTypedData(twoBlocks, bitSize, signer, account, app, 421614));
        // one block for a 256-bit value
        assert.throws(() => buildValidateCiphertextTypedData(ciphertext, MAX_PLAINTEXT_BIT_SIZE, signer, account, app, 421614));
        // no value has this bit size
        assert.throws(() => buildValidateCiphertextTypedData(ciphertext, 7, signer, account, app, 421614));
        // the bit size is above the largest
        assert.throws(() => buildValidateCiphertextTypedData(ciphertext, MAX_PLAINTEXT_BIT_SIZE + 1, signer, account, app, 421614));
        // the bit size is a string
        assert.throws(() => buildValidateCiphertextTypedData(ciphertext, '64', signer, account, app, 421614));
        // the app is not 20 bytes
        assert.throws(() => buildValidateCiphertextTypedData(ciphertext, bitSize, signer, account, app.subarray(1), 421614));

        // A request with no chain, or with a zero address, is one bubble refuses
        assert.throws(() => buildValidateCiphertextTypedData(ciphertext, bitSize, signer, account, app, 0), /chainId must be/);
        const zeroAddress = Buffer.alloc(ADDRESS_SIZE);
        assert.throws(() => buildValidateCiphertextTypedData(ciphertext, bitSize, zeroAddress, account, app, 421614), /signer must not be the zero address/);
        assert.throws(() => buildValidateCiphertextTypedData(ciphertext, bitSize, signer, zeroAddress, app, 421614), /account must not be the zero address/);
        assert.throws(() => buildValidateCiphertextTypedData(ciphertext, bitSize, signer, account, zeroAddress, 421614), /app must not be the zero address/);
    });

    // Test case for verify signature
    it('should sign a fixed message and write the signature to a file', () => {
        // Arrange
        // Simulate the generation of random bytes
        const sender = Buffer.from('8f01160c98e5cdfa625197849c85cf5fc1f76b1b', 'hex');
        const addr = Buffer.from('69413851f025306dbe12c48ff2225016fc5bbe1b', 'hex');
        const ct = Buffer.from('81ff8a56f19f4ffd576e57a01f3c0f256de80517a4e4385470d1c33fe7804fe7', 'hex');
        const key = Buffer.from('3840f44be5805af188e9b42dda56eb99eefc88d7a6db751017ff16d0c5f8143e', 'hex');

        // Act
        // Generate the signature
        const signature = signIT(sender, addr, ct, key);

        const filename = 'test_jsSignature.txt'; // Name of the file to write to

        // Convert hexadecimal string to buffer
        let sigString = signature.toString('hex');

        // Write buffer to the file, this simulates the communication between the evm (golang) and the user (python/js)
        fs.writeFile(filename, sigString, (err) => {
            if (err) {
                console.error('Error writing to file:', err);
                return;
            }
        });
    });

    it('should prepareMessage using fixed data', async () => {
        // Arrange
        // Simulate the generation of random bytes
        const plaintext = BigInt("100");
        const userKey = 'b3c3fe73c1bb91862b166a29fe1d63e9';
        const senderAddress ='0x8f01160c98e5cdfa625197849c85cf5fc1f76b1b';
        const contractAddress = '0x69413851f025306dbe12c48ff2225016fc5bbe1b';
        const signingKey = '0x3840f44be5805af188e9b42dda56eb99eefc88d7a6db751017ff16d0c5f8143e';

        // Act
        // Generate the signature
        const {
            message
        } = prepareMessage(plaintext, senderAddress, userKey, contractAddress);

        const wallet = new ethers.Wallet(signingKey);
        const signature = await wallet.signMessage(message);

        const recoveredAddress = ethers.verifyMessage(message, signature);

        // Assert
        assert.strictEqual(recoveredAddress.toLowerCase(), senderAddress.toLowerCase());
    });


    it('should reject a negative plaintext when preparing an IT', () => {
        const userKey = Buffer.from('b3c3fe73c1bb91862b166a29fe1d63e9', 'hex');
        const userAddress = Buffer.from('8f01160c98e5cdfa625197849c85cf5fc1f76b1b', 'hex');

        assert.throws(() => prepareIT(BigInt(-100), userKey, userAddress), RangeError);
        assert.throws(() => prepareIT256(BigInt(-100), userKey, userAddress), RangeError);
        assert.throws(() => prepareIT256(-(BigInt(1) << BigInt(200)), userKey, userAddress), RangeError);
        assert.throws(() => prepareIT(-(BigInt(1) << BigInt(200)), userKey, userAddress), /non-negative/);
    });

    // Test case for verify signature
    it('should prepare IT using fixed data', () => {
        // Arrange
        // Simulate the generation of random bytes
        const plaintext = BigInt("100");
        const userKey = Buffer.from('b3c3fe73c1bb91862b166a29fe1d63e9', 'hex');
        const sender = new ethereumjsUtil.Address(ethereumjsUtil.toBuffer(Buffer.from('8f01160c98e5cdfa625197849c85cf5fc1f76b1b', 'hex')));
        
        // Act
        // Generate the signature
        const {userAddress, ctInt} = prepareIT(plaintext, userKey, sender);

        const ctHex = ctInt.toString(HEX_BASE).padStart(CT_SIZE * 2, '0');
        // Create a Buffer to hold the bytes
        const ctBuffer = Buffer.from(ctHex, 'hex'); 
        
        // Write Buffer to file to later check in Go
        fs.writeFileSync("test_jsIT.txt", ctHex);

        // Decrypt the ct and check the decrypted value is equal to the plaintext
        const decryptedBuffer = decrypt(userKey, ctBuffer.subarray(BLOCK_SIZE, ctBuffer.length), ctBuffer.subarray(0, BLOCK_SIZE));

        // Convert the plaintext to bytes
        const hexString = plaintext.toString(16);
        const plaintextBytes = Buffer.from(hexString, 'hex'); 
        // Assert
        assert.deepStrictEqual(plaintextBytes, decryptedBuffer.subarray(decryptedBuffer.length - plaintextBytes.length, decryptedBuffer.length));
    });

    // Test case for verify signature
    it('should prepare IT 256 bits using fixed data', () => {
        // Arrange
        // Simulate the generation of random bytes
        const plaintext = BigInt("34028236692093846346337460743176821145600");
        const userKey = Buffer.from('b3c3fe73c1bb91862b166a29fe1d63e9', 'hex');;
        const sender = new ethereumjsUtil.Address(ethereumjsUtil.toBuffer(Buffer.from('8f01160c98e5cdfa625197849c85cf5fc1f76b1b', 'hex')));
        
        // Act
        // Generate the signature
        const {userAddress, ciphertext} = prepareIT256(plaintext, userKey, sender);

        const ctHighBytes = Buffer.alloc(CT_SIZE); // Allocate a buffer of size 32 bytes
        writeBigUInt256BE(ctHighBytes, ciphertext.ciphertextHigh); // Write the uint256 value to the buffer as big-endian
        const ctLowBytes = Buffer.alloc(CT_SIZE); // Allocate a buffer of size 32 bytes
        writeBigUInt256BE(ctLowBytes, ciphertext.ciphertextLow); // Write the uint256 value to the buffer as big-endian
        // Decrypt the ct and check the decrypted value is equal to the plaintext
        const decryptedBuffer = decrypt(userKey, ctHighBytes.subarray(BLOCK_SIZE, ctHighBytes.length), ctHighBytes.subarray(0, BLOCK_SIZE), ctLowBytes.subarray(BLOCK_SIZE, ctLowBytes.length), ctLowBytes.subarray(0, BLOCK_SIZE));

        // Convert the plaintext to bytes
        const hexString = plaintext.toString(16).padStart(64, '0');
        const plaintextBytes = Buffer.from(hexString, 'hex'); 

        // Assert
        assert.deepStrictEqual(plaintextBytes, decryptedBuffer);
    });

    // Test case for test rsa encryption scheme
    it('should encrypt and decrypt a message using RSA scheme', () => {
        // Arrange
        const plaintext = Buffer.from('hello world');

        const { publicKey, privateKey } = generateRSAKeyPair();

        // Act
        const ciphertext = encryptRSA(publicKey, plaintext);
        
        const hexString = privateKey.toString('hex') + "\n" + publicKey.toString('hex');

        // Write buffer to the file
        const filename = 'test_jsRSAEncryption.txt'; // Name of the file to write to
        fs.writeFile(filename, hexString, (err) => {
            if (err) {
                console.error('Error writing to file:', err);
                return;
            }
        });

        const decrypted = decryptRSA(privateKey, ciphertext);

        // Assert
        assert.deepStrictEqual(plaintext, decrypted);
    });

    function readHexFromFile(filename) {
        return new Promise((resolve, reject) => {
            fs.readFile(filename, 'utf8', (err, data) => {
                if (err) {
                    reject(err);
                    return;
                }
    
                const lines = data.trim().split('\n');
                if (lines.length >= 3) {
                    const hexData1 = lines[0].trim();
                    const hexData2 = lines[1].trim();
                    const hexData3 = lines[2].trim();
                    resolve([hexData1, hexData2, hexData3]);
                } else {
                    reject(new Error('Not enough lines in the file.'));
                }
            });
        });
    }

    // Test case for test rsa decryption scheme
    it('should decrypt a message using RSA scheme', () => {
        // Arrange
        const plaintext = Buffer.from('hello world');

        // Act
        // Read private key and ciphertext
        // Reading from file simulates the communication between the evm (golang) and the user (python/js)
        readHexFromFile('test_jsRSAEncryption.txt')
            .then(([hexData1, hexData2, hexData3]) => {
                const privateKey = Buffer.from(hexData1, 'hex');
                const ciphertext = Buffer.from(hexData3, 'hex');

                const decrypted = decryptRSA(privateKey, ciphertext);

                // Assert
                assert.deepStrictEqual(plaintext, decrypted);
                fs.unlinkSync('test_jsRSAEncryption.txt');
            })
            .catch(error => {
                console.error("Error reading file:", error);
        });
    });

    // Test case for test function signature
    it('should hash a function signature', () => {
        // Arrange
        const functionSig = 'sign(bytes)';

        // Act
        const hash = getFuncSig(functionSig);
        
        const filename = 'test_jsFunctionKeccak.txt'; // Name of the file to write to
        // Write Buffer to file
        fs.writeFileSync(filename, hash.toString('hex'));
    
    });


    // The counting rule is implemented three times in three languages. Nothing but a shared fixture keeps
    // them answering the same question, and a divergence between two of them is invisible to a suite that
    // exercises only one - which is how a real disagreement between this implementation and the Python one
    // reached review instead of failing here.
    it('should agree with the shared signer-counting vectors', () => {
        const vectors = JSON.parse(fs.readFileSync(VECTORS_PATH, 'utf8'));
        const message = Buffer.from(vectors.message, 'hex');

        // However many keys the vectors actually reach for, rather than a number picked to be large enough.
        const allCases = vectors.cases.concat(vectors.rejectedInputs);
        const keyCount = 1 + Math.max(
            ...allCases.map(c => c.signers),
            ...vectors.cases.flatMap(c => c.signedBy),
            ...vectors.cases.filter(c => c.plusStrangerKey !== undefined).map(c => c.plusStrangerKey),
        );

        // Derived, not stored: the fixture carries no secrets, only the rule that private key i is the byte
        // (i+1) repeated. Every language builds the same addresses from it.
        const privkeys = Array.from({ length: keyCount }, (_, i) => Buffer.alloc(KEY_SIZE, i + 1));
        const addressOf = (i) => ethereumjsUtil.toChecksumAddress(
            '0x' + ethereumjsUtil.pubToAddress(ethereumjsUtil.privateToPublic(privkeys[i])).toString('hex'));
        // r and s take equal halves of the signature, with the recovery id in the trailing byte.
        const componentSize = (SIGNATURE_SIZE - 1) / 2;
        const sign = (i) => {
            const s = ethereumjsUtil.ecsign(ethereumjsUtil.keccak256(message), privkeys[i]);
            return Buffer.concat([ethereumjsUtil.setLengthLeft(s.r, componentSize),
                                  ethereumjsUtil.setLengthLeft(s.s, componentSize),
                                  Buffer.from([s.v - V_OFFSET])]);
        };
        const signersFor = (c) => {
            const signers = Array.from({ length: c.signers }, (_, i) => addressOf(i));
            if (c.duplicatePosition) {
                const source = signers[c.duplicatePosition[0]];
                signers[c.duplicatePosition[1]] = c.lowercaseDuplicate ? source.toLowerCase() : source;
            }
            return signers;
        };

        for (const c of vectors.cases) {
            const signatures = c.signedBy.map(sign);
            if (c.plusStrangerKey !== undefined) signatures.push(sign(c.plusStrangerKey));
            assert.strictEqual(verifySignatures(message, signatures, signersFor(c), c.N, c.T), c.expected, c.name);
        }
        for (const c of vectors.rejectedInputs) {
            // Fourth argument, not third: chai reads the third as a message matcher, so passing the case
            // name there asserts the error text rather than labelling the failure.
            assert.throws(() => verifySignatures(message, [sign(0)], signersFor(c), c.N, c.T),
                          RangeError, null, c.name);
        }
    });
});


