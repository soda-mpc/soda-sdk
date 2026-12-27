import unittest
from unittest import mock
import json
import tempfile
import os
import copy
from Crypto.PublicKey import ECC
from Crypto.Random import get_random_bytes
from crypto import encrypt, decrypt, load_aes_key, write_aes_key, generate_aes_key, signIT, generate_rsa_keypair, encrypt_rsa, decrypt_rsa, get_func_sig, prepare_IT, generate_ECDSA_private_key, prepare_IT_256, verify_signatures, sign_eip712, build_onboard_user_typed_data, build_encrypt_to_user_typed_data, build_transient_insert_permission_typed_data, build_burn_note_typed_data, build_validate_ciphertext_typed_data, MAX_PLAINTEXT_BIT_SIZE, recover_address_from_eip712_signature, build_encrypt_to_user_result_typed_data, eip712_signed_message
from crypto import BLOCK_SIZE, ADDRESS_SIZE, BYTES32_SIZE, CT_SIZE, KEY_SIZE, SIGNATURE_SIZE, MAX_CHAIN_ID, keccak256
from eth_keys import keys
from eth_utils import keccak
from web3 import Account
from eth_account.messages import encode_defunct, encode_typed_data

class TestMpcHelper(unittest.TestCase):
    def setUp(self):
        # Create a temporary directory for key files
        self.temp_dir = tempfile.TemporaryDirectory()

    def tearDown(self):
        # Clean up the temporary directory
        self.temp_dir.cleanup()

    def test_encrypt_decrypt(self):
        # Arrange
        # Generate a key
        key = generate_aes_key()

        # Provide plaintext integer
        plaintext_integer = 100
        
        # Convert the integer to a byte slice with size aligned to 8.
        plaintext_message = plaintext_integer.to_bytes((plaintext_integer.bit_length() + 7) // 8, 'big')

        # Act
        # Call the encrypt function
        ciphertext, r = encrypt(key, plaintext_message)

        # Writing to a file to later check in Go
        with open("test_pythonEncryption.txt", "w") as f:
            f.write(key.hex())
            f.write("\n")
            f.write(ciphertext.hex())
            f.write("\n")
            f.write(r.hex())

        # Call the decrypt function
        decrypted_message = decrypt(key, r, ciphertext)

        decrypted_integer = int.from_bytes(decrypted_message, 'big')

        # Assert
        # Ensure the decrypted message is equal to the original plaintext
        self.assertEqual(plaintext_integer, decrypted_integer)

    def test_load_write_aes_key(self):
        # Arrange
        # Generate a key
        key = generate_aes_key()
        
        # Act
        # Create the file path for the key
        key_file_path = os.path.join(self.temp_dir.name, "key.txt")
        write_aes_key(key_file_path, key)

        # Load the key from the file
        loaded_key = load_aes_key(key_file_path)

        # Assert
        # Ensure the loaded key is equal to the original key
        self.assertEqual(loaded_key, key)

        # Remove the key file
        os.remove(key_file_path)

    def test_invalid_plaintext_size(self):
        # Arrange
        # Generate a key
        key = generate_aes_key()

        # Invalid plaintext size (more than block_size)
        invalid_plaintext = bytes(BLOCK_SIZE + 1)

        # Act and Assert
        # Expect an error to be thrown when decrypting
        with self.assertRaises(ValueError):
            encrypt(key, invalid_plaintext)

    def test_invalid_ciphertext_size(self):
        # Arrange
        # Generate a key
        key = generate_aes_key()

        # Invalid ciphertext size (less than block_size)
        invalid_ciphertext = b'\x01\x02\x03'

        # Act and Assert
        # Expect an error to be thrown when decrypting
        with self.assertRaises(ValueError):
            decrypt(key, get_random_bytes(BLOCK_SIZE), invalid_ciphertext)

    def test_invalid_random_size(self):
        # Arrange
        # Generate a key
        key = generate_aes_key()

        # Invalid ciphertext size (less than block_size)
        invalid_random = b'\x01\x02\x03'

        # Act and Assert
        # Expect an error to be thrown when decrypting
        with self.assertRaises(ValueError):
            decrypt(key, invalid_random, get_random_bytes(BLOCK_SIZE))

    def test_invalid_key_length(self):
        # Arrange
        # Invalid key length (less than block_size)
        invalid_key = get_random_bytes(3)

        # Act and Assert
        # Expect an error to be thrown when writing the key
        with self.assertRaises(ValueError):
            write_aes_key(os.path.join(self.temp_dir.name, "/invalid_key.txt"), invalid_key)

        # Expect an error to be thrown when writing the key
        with self.assertRaises(ValueError):
            encrypt(invalid_key, get_random_bytes(3))
        
        # Expect an error to be thrown when writing the key
        with self.assertRaises(ValueError):
            decrypt(invalid_key, get_random_bytes(3), get_random_bytes(3))

    def test_generated_ecdsa_key_is_32_bytes(self):
        """A key whose number is small keeps its leading zero bytes."""
        small_key = ECC.construct(curve='P-256', d=1)
        with mock.patch('crypto.ECC.generate', return_value=small_key):
            key = generate_ECDSA_private_key()
        self.assertEqual(key, bytes(KEY_SIZE - 1) + b'\x01')

    def test_signature(self):
        # Arrange
        sender = os.urandom(ADDRESS_SIZE)
        addr = os.urandom(ADDRESS_SIZE)
        key = generate_ECDSA_private_key()

        # Create plaintext with the value 100 as a big integer with less than 128 bits
        plaintext_integer = 100
        # Convert the integer to a byte slice with size aligned to 8.
        plaintext_message = plaintext_integer.to_bytes((plaintext_integer.bit_length() + 7) // 8, 'little')
        # Call the encrypt function
        ciphertext, r = encrypt(generate_aes_key(), plaintext_message)
        ct = ciphertext + r

        # Act
        # Call the sign function
        signature_bytes = signIT(sender, addr, ct, key)

        signers = [Account.from_key(key).address]
        verified = verify_signatures(sender + addr + ct, [signature_bytes], signers)
       
        # Assert
        self.assertEqual(verified, True)

    def test_signature_eip191(self):
        # Arrange
        sender = os.urandom(ADDRESS_SIZE)
        addr = os.urandom(ADDRESS_SIZE)
        key = generate_ECDSA_private_key()

        # Create plaintext with the value 100 as a big integer with less than 128 bits
        plaintext_integer = 100
        # Convert the integer to a byte slice with size aligned to 8.
        plaintext_message = plaintext_integer.to_bytes((plaintext_integer.bit_length() + 7) // 8, 'little')
        # Call the encrypt function
        ciphertext, r = encrypt(generate_aes_key(), plaintext_message)
        ct = ciphertext + r

        # Act
        # Call the sign function
        signature_bytes = signIT(sender, addr, ct, key, eip191=True)

        # Create the message to be
        message = sender + addr + ct
        encoded_message = encode_defunct(primitive=message)
        recovered_address = Account.recover_message(encoded_message, signature=signature_bytes)

        account_address = Account.from_key(key).address

        # Assert
        self.assertEqual(recovered_address, account_address)

    def test_recover_address_from_eip712_signature_onboard(self):
        _, rsa_public_key = generate_rsa_keypair()
        key = generate_ECDSA_private_key()
        account = Account.from_key(key)

        typed_data = build_onboard_user_typed_data(
            rsa_public_key,
            bytes.fromhex(account.address[2:]),
            chain_id=0,
        )
        signature = sign_eip712(typed_data, key)
        recovered_address = recover_address_from_eip712_signature(typed_data, signature)

        self.assertEqual(recovered_address, account.address)

        # A tampered payload must recover a DIFFERENT address, proving the
        # EIP-712 encoding is exercised, not just the signature primitive.
        tampered_address = copy.deepcopy(typed_data)
        tampered_address["message"]["address"] = "0x" + "00" * ADDRESS_SIZE
        self.assertNotEqual(
            recover_address_from_eip712_signature(tampered_address, signature),
            account.address,
        )

        tampered_chain_id = copy.deepcopy(typed_data)
        tampered_chain_id["domain"]["chainId"] += 1
        self.assertNotEqual(
            recover_address_from_eip712_signature(tampered_chain_id, signature),
            account.address,
        )

    def test_onboard_typed_data_takes_the_rsa_key_as_bytes_or_0x_hex(self):
        """The onboard builder hashes the RSA key's bytes: given as bytes or as 0x-prefixed hex it builds the
        same typed data, and an empty key or anything else, which would be hashed as text, is refused."""
        rsa_public_key = bytes([0x33]) * 48
        address = bytes([0x44]) * ADDRESS_SIZE
        from_bytes = build_onboard_user_typed_data(rsa_public_key, address)
        self.assertEqual(build_onboard_user_typed_data(bytearray(rsa_public_key), address), from_bytes)
        self.assertEqual(build_onboard_user_typed_data("0x" + rsa_public_key.hex(), address), from_bytes)
        not_hex = (rsa_public_key.hex(), "0x" + rsa_public_key.hex()[:-1], "0xzz", "an rsa key", "0X" + rsa_public_key.hex(), None, 7)
        empty = (b"", bytearray(), "", "0x")
        for refused in not_hex + empty:
            with self.assertRaises(ValueError):
                build_onboard_user_typed_data(refused, address)

    def test_typed_data_builders_refuse_a_chain_id_that_names_no_chain(self):
        """The builders whose tests are not bound to a vector refuse the same chain ids as the others."""
        chain_id = 421614
        address = bytes([0x66]) * ADDRESS_SIZE
        word = bytes([0x11]) * BYTES32_SIZE
        _, rsa_public_key = generate_rsa_keypair()
        builders = {
            "encrypt to user": lambda chain: build_encrypt_to_user_typed_data([word], None, chain),
            "transient insert": lambda chain: build_transient_insert_permission_typed_data(0, address, address, chain, address),
            "burn note": lambda chain: build_burn_note_typed_data(word, word * 2, 0, address, address, chain),
            "validate ciphertext": lambda chain: build_validate_ciphertext_typed_data(word, 1, address, address, address, chain),
        }
        for name, build in builders.items():
            self.assertEqual(build(chain_id)["domain"]["chainId"], chain_id)
            for bad_chain_id in (None, str(chain_id), -1, 1.5, True, MAX_CHAIN_ID + 1):
                with self.subTest(builder=name, chain_id=bad_chain_id):
                    with self.assertRaisesRegex(ValueError, "chain_id"):
                        build(bad_chain_id)

        # Onboarding names no chain: chain 0 is the default and the only chain id accepted
        self.assertEqual(build_onboard_user_typed_data(rsa_public_key, address)["domain"]["chainId"], 0)
        self.assertEqual(build_onboard_user_typed_data(rsa_public_key, address, 0)["domain"]["chainId"], 0)
        for bad_chain_id in (chain_id, None, "0", -1, 0.0, False, MAX_CHAIN_ID + 1):
            with self.subTest(builder="onboard user", chain_id=bad_chain_id):
                with self.assertRaisesRegex(ValueError, "chain_id"):
                    build_onboard_user_typed_data(rsa_public_key, address, bad_chain_id)

    def test_recover_address_from_eip712_signature_encrypt(self):
        key = generate_ECDSA_private_key()
        account = Account.from_key(key)
        handle = bytes.fromhex("81ff8a56f19f4ffd576e57a01f3c0f256de80517a4e4385470d1c33fe7804fe7")

        typed_data = build_encrypt_to_user_typed_data([handle], owner=None, chain_id=11155111)
        signature = sign_eip712(typed_data, key)
        recovered_address = recover_address_from_eip712_signature(typed_data, signature)

        self.assertEqual(recovered_address, account.address)

        # Tampering owner or a handle must change the recovered address.
        tampered_owner = copy.deepcopy(typed_data)
        tampered_owner["message"]["owner"] = account.address
        self.assertNotEqual(
            recover_address_from_eip712_signature(tampered_owner, signature),
            account.address,
        )

        tampered_handle = copy.deepcopy(typed_data)
        tampered_handle["message"]["handles"][0] = "0x" + "00" * BYTES32_SIZE
        self.assertNotEqual(
            recover_address_from_eip712_signature(tampered_handle, signature),
            account.address,
        )

    def test_encrypt_to_user_result_typed_data(self):
        """The evaluators' signature over an encrypt-to-user reply.

        The shared vector is the one the js/ and ts/ suites read: two handles, a user, a ciphertext of each
        width. All of them must produce the same digest.
        """
        vector_path = os.path.join(os.path.dirname(__file__), "..", "..", "testVectors", "encryptToUserResult.json")
        with open(vector_path) as f:
            v = json.load(f)

        def from_hex(value):
            return bytes.fromhex(value[2:])

        handles = [from_hex(handle) for handle in v["handles"]]
        user = from_hex(v["user"])
        ciphertexts = [from_hex(ciphertext) for ciphertext in v["ciphertexts"]]
        chain_id = v["chainId"]
        # The signed message is 0x19 0x01, then the domain separator, then the struct hash
        expected_message = b"\x19\x01" + from_hex(v["domainSeparator"]) + from_hex(v["structHash"])
        expected_digest = from_hex(v["digest"])

        typed_data = build_encrypt_to_user_result_typed_data(handles, user, ciphertexts, chain_id)
        message = eip712_signed_message(typed_data)
        self.assertEqual(message, expected_message)
        self.assertEqual(keccak(message), expected_digest)

        # The evaluators sign keccak256 of the message, which is what verify_signatures recovers the signers
        # from: one evaluator, with its operator and Soda instances.
        privkeys = [keys.PrivateKey(bytes([i + 1] * KEY_SIZE)) for i in range(2)]
        signers = [key.public_key.to_checksum_address() for key in privkeys]
        signatures = [key.sign_msg_hash(keccak(message)).to_bytes() for key in privkeys]
        self.assertTrue(verify_signatures(message, signatures, signers, 1, 1))

        # The same signatures do not verify for another user, another chain, another ciphertext, or the
        # handles and ciphertexts outside the typed data.
        other_user = build_encrypt_to_user_result_typed_data(handles, b"\x77" * ADDRESS_SIZE, ciphertexts, chain_id)
        other_chain = build_encrypt_to_user_result_typed_data(handles, user, ciphertexts, chain_id + 1)
        other_ciphertext = build_encrypt_to_user_result_typed_data(handles, user, [ciphertexts[0], b"\xcc" * CT_SIZE], chain_id)
        for name, other in (("user", other_user), ("chain", other_chain), ("ciphertext", other_ciphertext)):
            with self.subTest(other=name):
                self.assertFalse(verify_signatures(eip712_signed_message(other), signatures, signers, 1, 1))
        self.assertFalse(verify_signatures(b"".join(handles) + b"".join(ciphertexts), signatures, signers, 1, 1))

        # Splitting the same ciphertext bytes differently between the handles is a different message
        resplit = build_encrypt_to_user_result_typed_data(
            handles, user, [b"\xaa" * CT_SIZE + b"\xbb" * CT_SIZE, b"\xbb" * CT_SIZE], chain_id)
        self.assertNotEqual(eip712_signed_message(resplit), message)

        with self.assertRaises(ValueError):
            build_encrypt_to_user_result_typed_data(handles, user, ciphertexts[:1], chain_id)
        with self.assertRaises(ValueError):
            build_encrypt_to_user_result_typed_data(handles, user, [ciphertexts[0], b"\xbb" * (CT_SIZE + 1)], chain_id)

        # A handle that is not 32 bytes, an int that does not fit in 32 bytes, a handle of another type, and a
        # user that is not an address are refused
        with self.assertRaises(ValueError):
            build_encrypt_to_user_result_typed_data([b"\x11" * (BYTES32_SIZE - 1), handles[1]], user, ciphertexts, chain_id)
        with self.assertRaises(ValueError):
            build_encrypt_to_user_result_typed_data([2 ** (BYTES32_SIZE * 8), handles[1]], user, ciphertexts, chain_id)
        with self.assertRaises(ValueError):
            build_encrypt_to_user_result_typed_data(["0x" + "11" * BYTES32_SIZE, handles[1]], user, ciphertexts, chain_id)
        with self.assertRaises(ValueError):
            build_encrypt_to_user_result_typed_data(handles, b"\x66" * (ADDRESS_SIZE + 1), ciphertexts, chain_id)

        # Handles given as ints are the same handles
        int_handles = [int.from_bytes(handle, "big") for handle in handles]
        self.assertEqual(
            eip712_signed_message(build_encrypt_to_user_result_typed_data(int_handles, user, ciphertexts, chain_id)), message)

        # A bool is an int in Python, and is not a handle, in the request or in the result
        with self.assertRaises(ValueError):
            build_encrypt_to_user_result_typed_data([True, handles[1]], user, ciphertexts, chain_id)
        with self.assertRaises(ValueError):
            build_encrypt_to_user_typed_data([False], owner=None, chain_id=chain_id)

        # A chain that is missing or not a number is refused when the typed data is built
        for bad_chain_id in (None, "421614", -1, 1.5, True, MAX_CHAIN_ID + 1):
            with self.subTest(chain_id=bad_chain_id):
                with self.assertRaisesRegex(ValueError, "chain_id"):
                    build_encrypt_to_user_result_typed_data(handles, user, ciphertexts, bad_chain_id)

    def test_recover_address_from_eip712_signature_transient_insert(self):
        key = generate_ECDSA_private_key()
        account = Account.from_key(key)
        token = Account.create().address
        acl = Account.create().address

        typed_data = build_transient_insert_permission_typed_data(7, account.address, token, 421614, acl)
        signature = sign_eip712(typed_data, key)
        recovered_address = recover_address_from_eip712_signature(typed_data, signature)

        self.assertEqual(recovered_address, account.address)
        self.assertEqual(typed_data["message"]["user"], account.address)

        # Every signed field and both domain bindings must change the recovered address.
        tampered_nonce = copy.deepcopy(typed_data)
        tampered_nonce["message"]["nonce"] += 1
        self.assertNotEqual(
            recover_address_from_eip712_signature(tampered_nonce, signature),
            account.address,
        )

        tampered_user = copy.deepcopy(typed_data)
        tampered_user["message"]["user"] = "0x" + "00" * ADDRESS_SIZE
        self.assertNotEqual(
            recover_address_from_eip712_signature(tampered_user, signature),
            account.address,
        )

        tampered_contract = copy.deepcopy(typed_data)
        tampered_contract["message"]["contract"] = acl
        self.assertNotEqual(
            recover_address_from_eip712_signature(tampered_contract, signature),
            account.address,
        )

        tampered_verifying_contract = copy.deepcopy(typed_data)
        tampered_verifying_contract["domain"]["verifyingContract"] = token
        self.assertNotEqual(
            recover_address_from_eip712_signature(tampered_verifying_contract, signature),
            account.address,
        )

        tampered_chain_id = copy.deepcopy(typed_data)
        tampered_chain_id["domain"]["chainId"] += 1
        self.assertNotEqual(
            recover_address_from_eip712_signature(tampered_chain_id, signature),
            account.address,
        )

        with self.assertRaises(ValueError):
            build_transient_insert_permission_typed_data(-1, account.address, token, 421614, acl)

    def test_shared_transient_insert_grant_vector(self):
        """Pins the digest GCACL hashes on-chain. The JS and TS suites read the same file, so a field-order
        or domain-type slip in one language fails here instead of only on-chain."""
        vector_path = os.path.join(os.path.dirname(__file__), "..", "..", "testVectors", "transientInsertGrant.json")
        with open(vector_path) as f:
            v = json.load(f)

        key = bytes([v["signerKeyByte"]] * KEY_SIZE)
        self.assertEqual(Account.from_key(key).address, v["user"])

        typed_data = build_transient_insert_permission_typed_data(
            int(v["nonce"]), v["user"], v["contract"], v["chainId"], v["verifyingContract"])
        signable = encode_typed_data(full_message=typed_data)
        self.assertEqual("0x" + signable.header.hex(), v["domainSeparator"])
        self.assertEqual("0x" + signable.body.hex(), v["structHash"])
        self.assertEqual("0x" + keccak(b"\x19" + signable.version + signable.header + signable.body).hex(), v["digest"])

        signature = sign_eip712(typed_data, key)
        self.assertEqual(recover_address_from_eip712_signature(typed_data, signature), v["user"])

    def test_recover_address_from_eip712_signature_burn_note(self):
        key = generate_ECDSA_private_key()
        account = Account.from_key(key)
        x_ciphertext = bytes([0x11]) * BYTES32_SIZE
        q_ciphertext = bytes([0x12]) * (2 * BYTES32_SIZE)
        y = 0x44444444444444444444444444444444
        token = "0x" + "22" * ADDRESS_SIZE

        typed_data = build_burn_note_typed_data(x_ciphertext, q_ciphertext, y, token, account.address, 421614)
        signature = sign_eip712(typed_data, key)
        self.assertEqual(recover_address_from_eip712_signature(typed_data, signature), account.address)

        # Tampering the user or the note must change the recovered address.
        tampered_user = copy.deepcopy(typed_data)
        tampered_user["message"]["user"] = token
        self.assertNotEqual(recover_address_from_eip712_signature(tampered_user, signature), account.address)

        tampered_y = copy.deepcopy(typed_data)
        tampered_y["message"]["y"] = y + 1
        self.assertNotEqual(recover_address_from_eip712_signature(tampered_y, signature), account.address)

        # The same inputs hash the same in every SDK: this digest is pinned in the JS and TS tests too.
        signable = encode_typed_data(full_message=build_burn_note_typed_data(
            x_ciphertext, q_ciphertext, y, token, "0x" + "66" * ADDRESS_SIZE, 421614))
        digest = keccak256(b"\x19" + signable.version + signable.header + signable.body)
        self.assertEqual(digest.hex(), "3c77efbef2bf64c81279588f141b16f76e6bb2bf3814617b80231d6edcde9f29")

        # Sizes and types are checked
        with self.assertRaises(ValueError):  # x is not 32 bytes
            build_burn_note_typed_data(x_ciphertext[:-1], q_ciphertext, y, token, account.address, 421614)
        with self.assertRaises(ValueError):  # q is not 64 bytes
            build_burn_note_typed_data(x_ciphertext, q_ciphertext[:-1], y, token, account.address, 421614)
        with self.assertRaises(ValueError):  # y is above the uint128 range
            build_burn_note_typed_data(x_ciphertext, q_ciphertext, 2 ** 128, token, account.address, 421614)
        with self.assertRaises(ValueError):  # y is negative
            build_burn_note_typed_data(x_ciphertext, q_ciphertext, -1, token, account.address, 421614)
        with self.assertRaises(ValueError):  # y is a float, which the uint128 encoder would reject later
            build_burn_note_typed_data(x_ciphertext, q_ciphertext, 1.0, token, account.address, 421614)
        with self.assertRaises(ValueError):  # the token is not an address
            build_burn_note_typed_data(x_ciphertext, q_ciphertext, y, token[:-1], account.address, 421614)

    def test_recover_address_from_eip712_signature_validate_ciphertext(self):
        key = generate_ECDSA_private_key()
        signer = Account.from_key(key).address
        ciphertext = bytes([0x11]) * CT_SIZE
        bit_size = 64
        account = "0x" + "22" * ADDRESS_SIZE
        app = "0x" + "66" * ADDRESS_SIZE

        typed_data = build_validate_ciphertext_typed_data(ciphertext, bit_size, signer, account, app, 421614)
        signature = sign_eip712(typed_data, key)
        self.assertEqual(recover_address_from_eip712_signature(typed_data, signature), signer)

        # Tampering any signed field must change the recovered address.
        tampered_values = {
            "ciphertext": "0x" + "12" * CT_SIZE,
            "bitSize": 32,
            "signer": account,
            "account": app,
            "app": account,
        }
        for field, value in tampered_values.items():
            with self.subTest(tampered=field):
                tampered = copy.deepcopy(typed_data)
                tampered["message"][field] = value
                self.assertNotEqual(recover_address_from_eip712_signature(tampered, signature), signer)

        # The shared vectors are the ones the js/ and ts/ suites read. All of them must produce the same digests,
        # for a ciphertext of one block and for the two blocks of a 256-bit value.
        vector_path = os.path.join(os.path.dirname(__file__), "..", "..", "testVectors", "validateCiphertext.json")
        with open(vector_path) as f:
            v = json.load(f)

        def from_hex(value):
            return bytes.fromhex(value[2:])

        for case in v["cases"]:
            with self.subTest(bit_size=case["bitSize"]):
                message = eip712_signed_message(build_validate_ciphertext_typed_data(
                    from_hex(case["ciphertext"]), case["bitSize"], v["signer"], v["account"], v["app"], v["chainId"]))
                # The signed message is 0x19 0x01, then the domain separator, then the struct hash
                self.assertEqual(message, b"\x19\x01" + from_hex(v["domainSeparator"]) + from_hex(case["structHash"]))
                self.assertEqual(keccak(message), from_hex(case["digest"]))

        # A 128-bit value, the largest below 256 bits, takes one block and not two
        build_validate_ciphertext_typed_data(ciphertext, 128, signer, account, app, 421614)
        with self.assertRaises(ValueError):
            build_validate_ciphertext_typed_data(ciphertext * 2, 128, signer, account, app, 421614)

        # Sizes and types are checked
        with self.assertRaises(ValueError):  # the ciphertext is not 32 bytes
            build_validate_ciphertext_typed_data(ciphertext[:-1], bit_size, signer, account, app, 421614)
        with self.assertRaisesRegex(ValueError, "ciphertext must be bytes"):  # a string of 32 characters
            build_validate_ciphertext_typed_data("1" * 32, bit_size, signer, account, app, 421614)
        with self.assertRaisesRegex(ValueError, "ciphertext must be bytes"):  # a hex string
            build_validate_ciphertext_typed_data("0x" + ciphertext.hex(), bit_size, signer, account, app, 421614)
        with self.assertRaises(ValueError):  # two blocks for a value that is not 256 bits
            build_validate_ciphertext_typed_data(ciphertext * 2, bit_size, signer, account, app, 421614)
        with self.assertRaises(ValueError):  # one block for a 256-bit value
            build_validate_ciphertext_typed_data(ciphertext, MAX_PLAINTEXT_BIT_SIZE, signer, account, app, 421614)
        with self.assertRaises(ValueError):  # no value has this bit size
            build_validate_ciphertext_typed_data(ciphertext, 7, signer, account, app, 421614)
        with self.assertRaises(ValueError):  # the bit size is above the largest
            build_validate_ciphertext_typed_data(ciphertext, MAX_PLAINTEXT_BIT_SIZE + 1, signer, account, app, 421614)
        with self.assertRaises(ValueError):  # the bit size is True, which equals 1 in Python
            build_validate_ciphertext_typed_data(ciphertext, True, signer, account, app, 421614)
        with self.assertRaises(ValueError):  # the bit size is a float
            build_validate_ciphertext_typed_data(ciphertext, 64.0, signer, account, app, 421614)
        with self.assertRaises(ValueError):  # the app is not an address
            build_validate_ciphertext_typed_data(ciphertext, bit_size, signer, account, app[:-1], 421614)

        # A request with no chain, or with a zero address, is one bubble refuses
        with self.assertRaisesRegex(ValueError, "chain_id must be"):
            build_validate_ciphertext_typed_data(ciphertext, bit_size, signer, account, app, 0)
        zero_address = "0x" + "00" * 20
        with self.assertRaisesRegex(ValueError, "signer must not be the zero address"):
            build_validate_ciphertext_typed_data(ciphertext, bit_size, zero_address, account, app, 421614)
        with self.assertRaisesRegex(ValueError, "account must not be the zero address"):
            build_validate_ciphertext_typed_data(ciphertext, bit_size, signer, zero_address, app, 421614)
        with self.assertRaisesRegex(ValueError, "app must not be the zero address"):
            build_validate_ciphertext_typed_data(ciphertext, bit_size, signer, account, zero_address, 421614)

    def test_fixedMSG_Signature(self):
        # Arrange
        sender = bytes.fromhex("8f01160c98e5cdfa625197849c85cf5fc1f76b1b")
        addr = bytes.fromhex("69413851f025306dbe12c48ff2225016fc5bbe1b")
        ct = bytes.fromhex("81ff8a56f19f4ffd576e57a01f3c0f256de80517a4e4385470d1c33fe7804fe7")
        key = bytes.fromhex("3840f44be5805af188e9b42dda56eb99eefc88d7a6db751017ff16d0c5f8143e")

        # Act
        # Call the sign function
        signature_bytes = signIT(sender, addr, ct, key)
        # Write hexadecimal string to a file, this simulates the communication between the evm (golang) and the user (python/js)
        with open("test_pythonSignature.txt", "w") as f:
            f.write(signature_bytes.hex())
        
        # Create the message to be 
        message = sender + addr + ct

        pk = keys.PrivateKey(key)
        signature = keys.Signature(signature_bytes)
        # Verify the signature against the message hash and the public key
        verified = signature.verify_msg(message, pk.public_key)
       
        # Assert
        self.assertEqual(verified, True)
    
    def test_prepareIT(self):
        # Arrange
        plaintext = 100
        userKey = bytes.fromhex("b3c3fe73c1bb91862b166a29fe1d63e9")
        # Create an account object manually
        sender = Account()
        sender.address = "0x8f01160c98e5cdfa625197849c85cf5fc1f76b1b"
        
        # Act
        # Call the sign function
        sender, ct = prepare_IT(plaintext, userKey, sender)
        # Write hexadecimal string to a file, this simulates the communication between the evm (golang) and the user (python/js)
        with open("test_pythonIT.txt", "w") as f:
            f.write(ct.to_bytes((ct.bit_length() + 7) // 8, 'big').hex())

        # Convert the integer to a byte slice with size aligned to 8.
        ctBytes = ct.to_bytes((ct.bit_length() + 7) // 8, 'big')

        decrypted = decrypt(userKey, ctBytes[BLOCK_SIZE:], ctBytes[:BLOCK_SIZE])
        decrypted_integer = int.from_bytes(decrypted, 'big')
        self.assertEqual(plaintext, decrypted_integer)

    def test_prepareIT_256(self):
        # Arrange
        plaintext = 1809251394333065553493296640760748560207343510400633813116524750123642650623
        userKey = bytes.fromhex("b3c3fe73c1bb91862b166a29fe1d63e9")
        # Create an account object manually
        sender = Account()
        sender.address = "0x8f01160c98e5cdfa625197849c85cf5fc1f76b1b"
        
        # Act
        # Call the sign function
        (_, ct) = prepare_IT_256(plaintext, userKey, sender)
        ctHigh, ctLow = ct
        # Convert the integer to a byte slice with size aligned to 8.
        ct1Bytes = ctHigh.to_bytes(2*BLOCK_SIZE, 'big')
        ct2Bytes = ctLow.to_bytes(2*BLOCK_SIZE, 'big')

        decrypted = decrypt(userKey, ct1Bytes[BLOCK_SIZE:2*BLOCK_SIZE], ct1Bytes[:BLOCK_SIZE], ct2Bytes[BLOCK_SIZE:2*BLOCK_SIZE], ct2Bytes[:BLOCK_SIZE])
        decrypted_integer = int.from_bytes(decrypted, 'big')
        self.assertEqual(plaintext, decrypted_integer)

    def test_rsa_encryption(self):
        # Arrange
        plaintext = b"hello world"
        private_key, public_key = generate_rsa_keypair()

        # Act
        ciphertext = encrypt_rsa(public_key, plaintext)

        # Writing to a file simulates the communication between the evm (golang) and the user (python/js)
        with open("test_pythonRSAEncryption.txt", "w") as f:
            f.write(private_key.hex())
            f.write("\n")
            f.write(public_key.hex())

        decrypted = decrypt_rsa(private_key, ciphertext)

        # Assert
        self.assertEqual(plaintext, decrypted)

    def test_get_func_sig(self):
        # Arrange
        functionSig = "sign(bytes)"
        # Act
        hashed = get_func_sig(functionSig)

        # Writing to a file simulates the communication between the evm (golang) and the user (python/js)
        with open("test_pythonFunctionKeccak.txt", "w") as f:
            f.write(hashed.hex())

    def test_signer_counting_vectors(self):
        """Run the shared T-of-N vectors that js/ and ts/ also run.

        The counting rule is implemented three times in three languages. Nothing but a shared fixture keeps
        them answering the same question, and a divergence between two of them is invisible to a suite that
        exercises only one - which is how a real disagreement between this file and js/crypto.mjs reached
        review instead of failing here.
        """
        vectors_path = os.path.join(os.path.dirname(__file__), "..", "..", "testVectors", "signerCounting.json")
        with open(vectors_path) as f:
            vectors = json.load(f)

        message = bytes.fromhex(vectors["message"])

        # However many keys the vectors actually reach for, rather than a number picked to be large enough.
        key_count = 1 + max(
            max(case["signers"] for case in vectors["cases"] + vectors["rejectedInputs"]),
            max((i for case in vectors["cases"] for i in case["signedBy"]), default=0),
            max((case["plusStrangerKey"] for case in vectors["cases"] if "plusStrangerKey" in case), default=0),
        )

        # Derived, not stored: the fixture carries no secrets, only the rule that private key i is the byte
        # (i+1) repeated. Every language builds the same addresses from it.
        privkeys = [keys.PrivateKey(bytes([i + 1] * KEY_SIZE)) for i in range(key_count)]

        # r and s take equal halves of the signature, with the recovery id in the trailing byte.
        component_size = (SIGNATURE_SIZE - 1) // 2

        def sign(index):
            signature = privkeys[index].sign_msg_hash(keccak(message))
            return (signature.r.to_bytes(component_size, "big")
                    + signature.s.to_bytes(component_size, "big")
                    + bytes([signature.v]))

        for case in vectors["cases"]:
            with self.subTest(case=case["name"]):
                signers = [privkeys[i].public_key.to_checksum_address() for i in range(case["signers"])]
                signatures = [sign(i) for i in case["signedBy"]]
                if "plusStrangerKey" in case:
                    signatures.append(sign(case["plusStrangerKey"]))
                actual = verify_signatures(message, signatures, signers, case["N"], case["T"])
                self.assertEqual(actual, case["expected"], case["name"])

        for case in vectors["rejectedInputs"]:
            with self.subTest(rejected=case["name"]):
                signers = [privkeys[i].public_key.to_checksum_address() for i in range(case["signers"])]
                if case.get("duplicatePosition"):
                    a, b = case["duplicatePosition"]
                    signers[b] = signers[a].lower() if case.get("lowercaseDuplicate") else signers[a]
                with self.assertRaises(ValueError, msg=case["name"]):
                    verify_signatures(message, [sign(0)], signers, case["N"], case["T"])


class TestDecrypt(unittest.TestCase):

    def test_rsa_decryption(self):
        # Arrange
        plaintext = b"hello world"
        private_key_hex = ""
        public_key_hex = ""
        cipher_hex = ""

        # Reading from file simulates the communication between the evm (golang) and the user (python/js)
        with open("test_pythonRSAEncryption.txt", "r") as file:
            private_key_hex = file.readline().strip()  
            public_key_hex = file.readline().strip()  
            cipher_hex = file.readline().strip()  

        private_key = bytes.fromhex(private_key_hex)  
        public_key = bytes.fromhex(public_key_hex)  
        ciphertext = bytes.fromhex(cipher_hex)  
        
        # Act
        decrypted = decrypt_rsa(private_key, ciphertext)

        # Assert
        self.assertEqual(plaintext, decrypted)

        os.remove("test_pythonRSAEncryption.txt")


if __name__ == '__main__':
    unittest.main()