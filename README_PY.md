# Soda-sdk

This SDK provides functionalities for AES and RSA encryption schemes, ECDSA signature scheme and some functionalties used for working with sodalabs interface.

## Table of Contents

- [Available functionalitioes](#available-functionalities)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [Usage](#usage)
- [Running tests](#running-tests)


## Available functionalities

The SDK support provide the following functionalities:

* AES encryption scheme:

    * Generate AES key  
    * Write AES key
    * Load AES key
    * Encrypt
    * Decrypt

* RSA encryption scheme:

    * Generate RSA key pair
    * Encrypt
    * Decrypt

* ECDSA signature scheme:
    * Generate ECDSA private key
    * Sign

* Hash:
    * Keccak 256

* Functionalities related to sodalabs InputText: 
    * Sign InputText function

        This function gets:
        - sender address bytes
        - contract address bytes
        - hashed function signature bytes
        - ciphertext bytes
        - ECDSA private key bytes.

        It appends the addresses, signature and ciphertext and signs the appended string using the private key.

    * Verify IT (Available only in Golang)
        This function gets:
        - sender address bytes
        - contract address bytes
        - hashed function signature bytes
        - ciphertext bytes
        - signature

        It verify the signature against the received data

    * Prepare InputText function

        This function gets:
        - plaintext 
        - AES key 
        - sender address

        It encrypts the plaintext using the AES key and returns the InputText: the ciphertext together with the sender address. The address is carried alongside the ciphertext, not mixed into it. No signature is required.
    * Get function signature

        This function get the function signature as a string and returned the keccak-256 value on the signature

* EIP-712 typed data (`sign_eip712` / `recover_address_from_eip712_signature` with a builder):
    * Onboard user and encrypt-to-user requests, verified off-chain by bubble
    * Encrypt-to-user result (`build_encrypt_to_user_result_typed_data(handles, user, ciphertexts, chain_id)`)

        The evaluators sign the reply to an encrypt-to-user request as this typed data. To check a reply, build it from
        your own request: the `handles` you asked for, the request's `chain_id`, and as `user` the account that signed
        the request, or, for a request sent without a signature, the owner it names. The reply's outputs are the
        `ciphertexts`. Never take the handles, the user or the chain from the reply. Then pass
        `eip712_signed_message(typed_data)` to `verify_signatures`.
    * Transient insert grant (`build_transient_insert_permission_typed_data(nonce, user, contract_address, chain_id, verifying_contract)`)

        A user signs this once so that `contract_address` (for example a token) may call `validateCiphertext` on the
        user's ciphertexts for one transaction, typically a relayed call paid by a facilitator. The contract consumes it
        with `GCACL.transientInsertPermission(user, nonce, signature)`. `nonce` is `GCACL.transientInsertNonce(user)` (checked
        against storage on-chain, so a signature is valid once) and `verifying_contract` is the GCACL proxy address on `chain_id`.
    * Validate-ciphertext request (`build_validate_ciphertext_typed_data(ciphertext, bit_size, signer, account, app, chain_id)`)

        A user signs this to have a ciphertext validated off-chain, in place of the chain's `validateCiphertext`.
        `signer` is the user whose key encrypted the value, `account` is the address that will call the app with the
        handle, and `app` is the contract that will use it. For a plain wallet `account` is the signer. `bit_size` is
        the bit size of the value: 1 for a bool, or 8, 16, 32, 64, 128 or 256.

        `ciphertext` is bytes, not the integer `prepare_IT` returns: write it as exactly 32 big-endian bytes, keeping
        leading zeros, with `ct_int.to_bytes(32, "big")`. For a 256-bit value, write the high and the low integers of
        `prepare_IT_256` the same way and join them, high half first. The `sender` argument of `prepare_IT` is not
        used for this request. For a value of up to 128 bits, the same 32 bytes are the `ciphertext` and the `r` that
        `encrypt` returns, joined in that order.
    * Burn-note request (`build_burn_note_typed_data(x_ciphertext, q_ciphertext, y, token, user, chain_id)`)

        A user signs this to have a note burned off-chain. `x_ciphertext` is the note's x encrypted to the user and
        `q_ciphertext` its quantity encrypted to the user, `y` is the note's y as an int (a uint128), `token` is the
        token the note belongs to and `user` is the user who signs.

        The ciphertexts are bytes, converted as for a validate-ciphertext request: `x_ciphertext` is the 32 bytes of
        the `prepare_IT` integer, and `q_ciphertext` the 64 bytes of the two `prepare_IT_256` integers, high half first.


### Prerequisites

Python should be installed on your system.

### Installation

```bash
pip install soda-bubble-sdk
```


### Usage

In order to use the functionalities of python SDK, first import the modules from 'crypto' file.
for example:

```bash 
from soda_python_sdk.crypto import prepare_IT, decrypt
```

Below is an example function from the python test file that demonstrate using some of the SDK functionality. Lets break it down:

```bash
from soda_python_sdk.crypto import prepare_IT, decrypt

block_size = 16

# Create inputs for prepare_IT
plaintext = 100                                               # plaintext
user_key = bytes.fromhex("b3c3fe73c1bb91862b166a29fe1d63e9")  # AES key from onboarding
sender = "0xd67fe7792f18fbd663e29818334a050240887c28"         # sender address

# prepare_IT returns the sender address and the ciphertext as an integer.
# No contract address, function signature or ECDSA key is involved.
sender_out, ct = prepare_IT(plaintext, user_key, sender)

# Decrypt the ciphertext with the same AES key and check it round-trips
# Pin the width: to_bytes(bit_length) would drop leading zero bytes and shift the split
ct_bytes = ct.to_bytes(block_size * 2, 'big')
# ct_bytes holds the encrypted data followed by the random r; decrypt takes them separately
decrypted = decrypt(user_key, ct_bytes[block_size:], ct_bytes[:block_size])
assert int.from_bytes(decrypted, 'big') == plaintext

# For 256-bit values use prepare_IT_256, which returns (sender, (ctHigh, ctLow))
```

This example uses the prepare_IT and decrypt functionalities of the python SDK.
More examples can be found in the test.py file.
