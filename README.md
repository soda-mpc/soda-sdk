# Soda Labs client SDK

The npm package is `gcevm-sdk`. The GitHub repository is `soda-mpc/soda-sdk`.

This SDK provides client-side AES-128 (FIPS 197) encryption of single values of up to 16 bytes (one block, with a fresh random nonce returned alongside the ciphertext; no authentication tag) and RSA encryption and ECDSA signing in Go, Python, and JavaScript/TypeScript, plus preparation of signed gcEVM encrypted inputs (InputText) in Python and JavaScript/TypeScript; the Go code signs and verifies InputText. A signed gcEVM InputText is a ciphertext plus a signature over sender, contract, function selector and ciphertext (`prepareIT` returns `{ ctInt, signature }`). For values of up to 256 bits, TypeScript/JavaScript exports `prepareIT256` and Python has `prepare_IT_256`; these prepare a signed gcEVM InputText by encrypting two 16-byte blocks separately with AES-128 (Go has no such helper, and the single-block `encrypt()` function itself is still limited to 16 bytes). Bubble encrypted inputs have a different shape (no signature) and are prepared by `soda-bubble-sdk`, which is built from the `bubble` branch of this repository. The npm package, built from the TypeScript sources, exports client crypto and input helpers, such as `encrypt`, `decrypt`, `generateAesKey`, `generateRSAKeyPair`, `encryptRSA`, `decryptRSA`, `generateECDSAPrivateKey`, `signIT` and `prepareIT`; Python exposes equivalents under its own names, such as `prepare_IT`. It does not include wrap, unwrap, token or ERC-7984 contract APIs.

About Bubble: Bubble by Soda Labs supports confidential on-chain transfers, where amounts and balances are encrypted and account addresses and contract calls remain public. The ERC-7984 confidential token contracts are in [soda-mpc/confidential-tokens](https://github.com/soda-mpc/confidential-tokens). Bubble's MPC layer uses garbled-circuit multi-party computation (GC-MPC) with standard AES; that describes the network's computation, not this SDK's single-block `encrypt()` helper.

- **Docs:** [docs.sodalabs.xyz](https://docs.sodalabs.xyz) | **Website:** [sodalabs.xyz](https://www.sodalabs.xyz) | **ERC-7984 contracts:** [soda-mpc/confidential-tokens](https://github.com/soda-mpc/confidential-tokens)

## Table of Contents

- [Available functionalities](#available-functionalities)
- [Installation](#installation)
- [Golang](#golang)
    - [Prerequisites](#prerequisites)
    - [Compilation](#compilation)
    - [Usage](#usage)
- [Python](#python)
    - [Prerequisites](#prerequisites-1)
    - [Usage](#usage-1)
- [JavaScript](#javascript)
    - [Prerequisites](#prerequisites-2)
    - [Usage](#usage-2)
- [Golang CLI](#golang-cli-tool-for-a-random-aes-encryption-and-decryption)
    - [Usage](#usage-3)
    - [Options](#options)
    - [Examples](#examples)

## Available functionalities

The SDK provides the following functionalities:

* AES encryption scheme:

    This is single-block AES-128 (values of up to 16 bytes) with no authentication tag (unauthenticated).

    Go exception: the Go `Encrypt` function (`golang_cli/crypto/crypto.go`) does not enforce the AES-128 key size or the 16-byte plaintext limit. It passes the key directly to `aes.NewCipher`, which accepts 16-byte, 24-byte and 32-byte keys (AES-128, AES-192 and AES-256), so a 24-byte or 32-byte key is used as given with no error; the Go example below does this, passing the 32-byte ECDSA private key to `Encrypt`, which therefore runs AES-256. A plaintext longer than 16 bytes is first left-padded with zeros to a multiple of 16 bytes (if it is not one already), and only the first 16 bytes of the padded value are encrypted; the rest is silently lost and no error is returned (for example, only the first 4 bytes of a 20-byte plaintext are encrypted). The 16-byte AES-128 key is the supported format: it is the only size the Python and TypeScript `encrypt` functions accept, and the only size the Go `GenerateAESKey`, `LoadAESKey` and `WriteAESKey` helpers produce or accept. Callers must pass a 16-byte AES-128 key and a plaintext of 1 to 16 bytes. An empty plaintext makes Go's `Encrypt` panic, for example when encrypting 0 via `big.Int.Bytes()`, which returns an empty slice for zero. Use `big.Int.FillBytes` with a 16-byte buffer instead; note that `FillBytes` itself panics if the value does not fit in 16 bytes, and it encodes the absolute value, so a negative value loses its sign.

    * Generate AES key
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

    * Prepare InputText function (Available only in Python and JavaScript/TypeScript)

        This function gets:
        - plaintext 
        - AES key 
        - sender address
        - contract address
        - function signature (as string in the Python case, or hashed in the JavaScript case)
        - ECDSA private key.

        It encrypt the plaintext using the AES key to get the ciphertext, then sign the concatination of the addresses, hashed function signature and ciphertext using the ECDSA private key.
    * Get function signature

        This function get the function signature as a string and returned the keccak-256 value on the signature

## Installation

Clone the repository:

```bash
git clone https://github.com/soda-mpc/soda-sdk.git
```

## Golang 

### Prerequisites

    Go (Golang) installed on your system.

### Compilation

Navigate to the project directory:

```bash
cd soda-sdk/golang_cli
```

Build the project:

```bash
go build
```

### Usage

Below is an example function from the Golang test file that demonstrate the signature functionality. Lets break it down:

```bash
func TestSignature(t *testing.T) {
    # Create random values for the sender and contract addresses and function signature
	sender := make([]byte, AddressSize)
	_, err := rand.Read(sender)
	addr := make([]byte, AddressSize)
	_, err = rand.Read(addr)
	funcSig := make([]byte, FuncSigSize)
	_, err = rand.Read(funcSig)

    # Generate ECDSA private key
	key := GenerateECDSAPrivateKey()
	require.NoError(t, err, "Failed to generate random key")

	# Create plaintext with the value 100 
	plaintextValue := big.NewInt(100)
	plaintextBytes := plaintextValue.Bytes()
    # Encrypt the plaintext 
	ciphertext, r, err := Encrypt(key, plaintextBytes)
	require.NoError(t, err, "Encrypt should not return an error")

	ct := append(ciphertext, r...)

	# Sign the sender, contract, function signature and ct using the generated ECDSA private key
	signature, err := SignIT(sender, addr, funcSig, ct, key)
	require.NoError(t, err, "Sign should not return an error")

	# Verify the signature
	verified := VerifyIT(sender, addr, funcSig, ct, signature)
	assert.Equal(t, verified, true, "Verify signature should return true")
}
```



## Python 

### Prerequisites

Python should be installed on your system.

Additionally, install the required libraries using the following commands:

```bash 
pip install pycryptodome
pip install eth-keys
pip install cryptography
pip install web3
```

### Usage

In order to use the functionalities of python SDK, first import the modules from 'crypto' file.
for example:

```bash 
from crypto import prepare_IT, decrypt
```

Below is an example function from the python test file that demonstrate using some of the SDK functionality. Lets break it down:

```bash
def test_prepareIT(self):
    # Create inputs for prepare_IT function
    plaintext = 100                                                     # plaintext 
    userKey = bytes.fromhex("b3c3fe73c1bb91862b166a29fe1d63e9")         # AES key
    sender = Account()                                                  # Sender account
    sender.address = "0xd67fe7792f18fbd663e29818334a050240887c28"
    contract = Account()                                                # Contract account
    contract.address = "0x69413851f025306dbe12c48ff2225016fc5bbe1b"
    func_sig = "test(bytes)"                                            # function signature as string
    signingKey = bytes.fromhex("3840f44be5805af188e9b42dda56eb99eefc88d7a6db751017ff16d0c5f8143e")  # ECDSA private key

    # Call prepare_IT function with the plaintext, AES key, sender and contract accounts, function signature and ECDSA private key
    ct, signature = prepare_IT(plaintext, userKey, sender, contract, func_sig, signingKey)
    # prepare_IT returns the ciphertext and the signature

    # Verify the signature
    sender_address_bytes = bytes.fromhex(sender.address[2:])     # Get the bytes of the accounts addresses
    contract_address_bytes = bytes.fromhex(contract.address[2:])
    func_hash = get_func_sig(func_sig)                           # Create the function signature
    # Create the signed message 
    message = sender_address_bytes + contract_address_bytes + func_hash + ctBytes
    pk = keys.PrivateKey(signingKey)
    signature = keys.Signature(signature)
    # Verify the signature against the message hash and the public key
    verified = signature.verify_msg(message, pk.public_key)
    self.assertEqual(verified, True)

    # Decrypt the ciphertext using the AES key and check the decrypted value agains the original plaintext
    ctBytes = ct.to_bytes((ct.bit_length() + 7) // 8, 'big')
    
    # ctBytes is divided into two components: random and encrypted data. The decrypt function processes each component separately. 
    decrypted = decrypt(userKey, ctBytes[block_size:], ctBytes[:block_size])
    decrypted_integer = int.from_bytes(decrypted, 'big')
    self.assertEqual(plaintext, decrypted_integer)
```

This example uses the prepare_IT and decrypt functionalities of the python SDK.
More examples can be found in the test.py file.

## JavaScript 

### Prerequisites

JavaScript should be installed on your system.
Additionally, navigate to the js directory and install the necessary JavaScript libraries by:

```bash 
npm install
```

### Usage

In order to use the functionalities of JavaScript SDK, first import the modules from 'crypto' file.
for example:

```bash 
import { encrypt } from './crypto.mjs';
```

Below is an example of RSA encryption scheme. The code can be found in the test.mjs file, lets break it down:

```bash
const plaintext = Buffer.from('I love soda labs');
# Generate RSA key pair
const { publicKey, privateKey } = generateRSAKeyPair();

# Encrypt the plaintext using the public key
const ciphertext = encryptRSA(publicKey, plaintext);

# Decrypt the ciphertext
const decrypted = decryptRSA(privateKey, ciphertext);

# Check the decrypted value agains the original plaintext
assert.deepStrictEqual(plaintext, decrypted);
```

## Running tests

We offer a test file for each supported language. 

It's important to note that running tests from inner directories is not advisable. Some tests rely on the output of others, and the execution order is critical. Running tests out of order may lead to failures. 

To run the tests correctly, use a bash file that executes the tests in the proper sequence. Navigate to the main directory and execute the following command:

```bash 
./testAll.sh
```

After running the tests using the provided bash file, the outcomes of the tests will be shown in your terminal or command prompt window. This output typically includes information about which tests passed, failed, or encountered errors, along with any additional details or logs generated during the testing process. It's essential to review this output to ensure that all tests have executed as expected and to address any issues that may have arisen.


## Golang CLI Tool for a random AES Encryption and Decryption

This command-line tool provides functionalities for encrypting and decrypting data using AES encryption. It also supports key generation and storage.

### Usage

```bash
cli-tool [OPTIONS]
```

#### Options:

- `--help`: Show help message

- `--encrypt`: Encrypt data.Provide a filename and plaintext as an additional argument.

- `--decrypt`: Decrypt data. Provide a filename and two encrypted hex strings as additional arguments.

- `--generate-key`: Generate key and save to specified file. Provide a filename.

### Examples:

#### Encryption:

```bash
cli-tool --encrypt keyfile.txt 1234567890123456
```

#### Decryption:

```bash
cli-tool --decrypt keyfile.txt <encrypted-hex-string> <random-hex-string>
```

#### Generate Key:

```bash
cli-tool --generate-key mykey.txt
```
