# Examples

Examples for every public method in the SDK, grouped by category. Snippets assume `using System.Text;`.

- [Symmetric](#symmetric)
- [Sponges](#sponges)
- [Asymmetric](#asymmetric)
- [Signatures](#signatures)
- [Post-Quantum Signatures](#post-quantum-signatures)
- [Post-Quantum Key Encapsulation](#post-quantum-key-encapsulation)
- [Key Exchange](#key-exchange)
- [Key Derivation](#key-derivation)
- [Random Bytes](#random-bytes)
- [Hashers](#hashers)
- [Password Hashers](#password-hashers)
- [Hybrid Encryption](#hybrid-encryption)
- [Compression](#compression)
- [Error Handling](#error-handling)
- [Handling Secrets](#handling-secrets)


### Symmetric
All the ciphers below are AEADs: decryption fails with a `CasException` (`CasErrorCode.DecryptionFailed`) if the ciphertext, the key, the nonce or the associated data is wrong.

- AES-GCM: Seal / Open (recommended)

`Aes256Seal` / `Aes128Seal` pick a fresh random 96-bit nonce for every message and return `nonce (12 bytes) || ciphertext || tag (16 bytes)`; `Aes256Open` / `Aes128Open` split it back apart. The caller never handles a nonce, so it can't reuse one. Random 96-bit nonces are safe for about 2^32 messages per key (NIST SP 800-38D): rotate the key before that.

The optional `aad` argument is associated data, such as a record id or a header: it is authenticated but not encrypted, and it is not included in the output. `Open` fails unless it gets the same `aad`. `null` (the default) means empty.

```csharp
using CasDotnetSdk.Symmetric;

AESWrapper aesWrapper = new AESWrapper();
byte[] key = aesWrapper.Aes256Key();
byte[] data = Encoding.UTF8.GetBytes("Hello World");
byte[] sealedMessage = aesWrapper.Aes256Seal(key, data);
byte[] opened = aesWrapper.Aes256Open(key, sealedMessage);

byte[] aad = Encoding.UTF8.GetBytes("record-42");
byte[] boundMessage = aesWrapper.Aes256Seal(key, data, aad);
byte[] boundOpened = aesWrapper.Aes256Open(key, boundMessage, aad);

byte[] key128 = aesWrapper.Aes128Key();
byte[] sealed128 = aesWrapper.Aes128Seal(key128, data, aad);
byte[] opened128 = aesWrapper.Aes128Open(key128, sealed128, aad);
```

- AES 256 (GCM) with a caller-supplied nonce

Use these only when a format dictates the nonce. Never encrypt two messages with the same nonce and key: with AES-GCM that reveals the XOR of the plaintexts and lets an attacker forge messages. Generate a new nonce for every message and send it along with the ciphertext; it is not secret.

```csharp
using CasDotnetSdk.Symmetric;

AESWrapper aesWrapper = new AESWrapper();
byte[] nonce = aesWrapper.GenerateAESNonce();
byte[] key = aesWrapper.Aes256Key();
byte[] data = Encoding.UTF8.GetBytes("Hello World");
byte[] encrypted = aesWrapper.Aes256Encrypt(nonce, key, data);
byte[] decrypted = aesWrapper.Aes256Decrypt(nonce, key, encrypted);
```

- AES 128 (GCM) with a caller-supplied nonce

```csharp
AESWrapper aesWrapper = new AESWrapper();
byte[] nonce = aesWrapper.GenerateAESNonce();
byte[] key = aesWrapper.Aes128Key();
byte[] data = Encoding.UTF8.GetBytes("Hello World");
byte[] encrypted = aesWrapper.Aes128Encrypt(nonce, key, data);
byte[] decrypted = aesWrapper.Aes128Decrypt(nonce, key, encrypted);
```

- AES-GCM with associated data and a caller-supplied nonce

The encrypt and decrypt methods take associated data as a fourth argument (`null` means empty). The result is `ciphertext || tag`, without the nonce.

```csharp
AESWrapper aesWrapper = new AESWrapper();
byte[] aad = Encoding.UTF8.GetBytes("record-42");
byte[] data = Encoding.UTF8.GetBytes("Hello World");

byte[] key = aesWrapper.Aes256Key();
byte[] nonce = aesWrapper.GenerateAESNonce();
byte[] encrypted = aesWrapper.Aes256Encrypt(nonce, key, data, aad);
byte[] decrypted = aesWrapper.Aes256Decrypt(nonce, key, encrypted, aad);

byte[] key128 = aesWrapper.Aes128Key();
byte[] nonce128 = aesWrapper.GenerateAESNonce();
byte[] encrypted128 = aesWrapper.Aes128Encrypt(nonce128, key128, data, aad);
byte[] decrypted128 = aesWrapper.Aes128Decrypt(nonce128, key128, encrypted128, aad);
```

- AES key from an X25519 shared secret

Both parties derive the same AES key from their X25519 shared secret (see [Key Exchange](#key-exchange)) and both public keys. The key is HKDF-SHA256 output bound to the cipher, the key size and both public keys, which can be passed in either order. A low-order peer public key is rejected with `CasErrorCode.InvalidKey`. These methods return only the key: `Aes256Seal` picks the nonce and puts it in front of the ciphertext.

```csharp
using CasDotnetSdk.KeyExchange;
using CasDotnetSdk.KeyExchange.Types;
using CasDotnetSdk.Symmetric;

X25519Wrapper x25519 = new X25519Wrapper();
X25519SecretPublicKey alice = x25519.GenerateSecretAndPublicKey();
X25519SecretPublicKey bob = x25519.GenerateSecretAndPublicKey();
byte[] aliceSecret = x25519.GenerateSharedSecret(alice.SecretKey, bob.PublicKey).SharedSecret;
byte[] bobSecret = x25519.GenerateSharedSecret(bob.SecretKey, alice.PublicKey).SharedSecret;

AESWrapper aesWrapper = new AESWrapper();
byte[] aliceKey = aesWrapper.Aes256KeyFromX25519SharedSecret(aliceSecret, alice.PublicKey, bob.PublicKey);
byte[] bobKey = aesWrapper.Aes256KeyFromX25519SharedSecret(bobSecret, bob.PublicKey, alice.PublicKey); // same key as aliceKey
byte[] aes128Key = aesWrapper.Aes128KeyFromX25519SharedSecret(aliceSecret, alice.PublicKey, bob.PublicKey);

byte[] sealedMessage = aesWrapper.Aes256Seal(aliceKey, Encoding.UTF8.GetBytes("Hello World"));
byte[] opened = aesWrapper.Aes256Open(bobKey, sealedMessage);
```

- AES-GCM-SIV (nonce-misuse resistant)

AES-GCM-SIV (RFC 8452) tolerates nonce reuse: encrypting two messages with the same key and nonce only reveals whether they were identical, instead of breaking confidentiality and authenticity as with AES-GCM. Use it when unique nonces can't be guaranteed. The Seal / Open methods still pick a fresh random 96-bit nonce per message and return `nonce (12 bytes) || ciphertext || tag (16 bytes)`; rotate the key before about 2^32 messages. Keys are 16 bytes (AES-128) or 32 bytes (AES-256).

```csharp
using CasDotnetSdk.Symmetric;

AesGcmSivWrapper siv = new AesGcmSivWrapper();
byte[] data = Encoding.UTF8.GetBytes("Hello World");
byte[] aad = Encoding.UTF8.GetBytes("record-42");

// Seal / Open (recommended)
byte[] key = siv.Aes256GcmSivKey();
byte[] sealedMessage = siv.Aes256GcmSivSeal(key, data, aad);
byte[] opened = siv.Aes256GcmSivOpen(key, sealedMessage, aad);

byte[] key128 = siv.Aes128GcmSivKey();
byte[] sealed128 = siv.Aes128GcmSivSeal(key128, data);
byte[] opened128 = siv.Aes128GcmSivOpen(key128, sealed128);

// Caller-supplied nonce, without and with associated data
byte[] nonce = siv.GenerateAesGcmSivNonce();
byte[] encrypted = siv.Aes256GcmSivEncrypt(nonce, key, data);
byte[] decrypted = siv.Aes256GcmSivDecrypt(nonce, key, encrypted);
byte[] encryptedWithAad = siv.Aes256GcmSivEncrypt(nonce, key, data, aad);
byte[] decryptedWithAad = siv.Aes256GcmSivDecrypt(nonce, key, encryptedWithAad, aad);

byte[] encrypted128 = siv.Aes128GcmSivEncrypt(nonce, key128, data);
byte[] decrypted128 = siv.Aes128GcmSivDecrypt(nonce, key128, encrypted128);
byte[] encrypted128WithAad = siv.Aes128GcmSivEncrypt(nonce, key128, data, aad);
byte[] decrypted128WithAad = siv.Aes128GcmSivDecrypt(nonce, key128, encrypted128WithAad, aad);
```

- ChaCha20-Poly1305

ChaCha20-Poly1305 (RFC 8439) takes a 32-byte key and a 12-byte nonce. `ChaCha20Poly1305Seal` picks a fresh random nonce per message and returns `nonce (12 bytes) || ciphertext || tag (16 bytes)`. Random 96-bit nonces are safe for about 2^32 messages per key: rotate the key before that. With the caller-supplied nonce methods, never reuse a nonce under the same key.

```csharp
using CasDotnetSdk.Symmetric;

ChaCha20Poly1305Wrapper chacha = new ChaCha20Poly1305Wrapper();
byte[] key = chacha.ChaCha20Poly1305Key();
byte[] data = Encoding.UTF8.GetBytes("Hello World");
byte[] aad = Encoding.UTF8.GetBytes("record-42");

// Seal / Open (recommended)
byte[] sealedMessage = chacha.ChaCha20Poly1305Seal(key, data, aad);
byte[] opened = chacha.ChaCha20Poly1305Open(key, sealedMessage, aad);

// Caller-supplied nonce, without and with associated data: a new nonce for every message
byte[] nonce = chacha.ChaCha20Poly1305Nonce();
byte[] encrypted = chacha.ChaCha20Poly1305Encrypt(nonce, key, data);
byte[] decrypted = chacha.ChaCha20Poly1305Decrypt(nonce, key, encrypted);

byte[] nonce2 = chacha.ChaCha20Poly1305Nonce();
byte[] encryptedWithAad = chacha.ChaCha20Poly1305Encrypt(nonce2, key, data, aad);
byte[] decryptedWithAad = chacha.ChaCha20Poly1305Decrypt(nonce2, key, encryptedWithAad, aad);
```


- More AEAD modes

`AeadWrapper` covers more modes with one API; pick one with `AeadMode`. `Seal` draws a fresh random nonce and returns it in front of the ciphertext, and every mode has a 16-byte tag. Use a key only with the mode it was generated for.

| `AeadMode` | Key | Nonce | Notes |
|---|---|---|---|
| `XChaCha20Poly1305` | 32 B | 24 B | random nonces are safe for any number of messages |
| `Xaes256Gcm` | 32 B | 24 B | C2SP XAES-256-GCM; likewise |
| `Aes128Siv`, `Aes256Siv` | 32 B, 64 B | 16 B | RFC 5297; resists nonce misuse |
| `Aes128Ccm`, `Aes256Ccm` | 16 B, 32 B | 12 B | messages up to 16 MiB; rotate the key before 2^32 messages |
| `Aes128Eax`, `Aes256Eax` | 16 B, 32 B | 16 B | |
| `Aes128Ocb3`, `Aes256Ocb3` | 16 B, 32 B | 12 B | RFC 7253; rotate the key before 2^32 messages |

```csharp
using CasDotnetSdk.Symmetric;
using CasDotnetSdk.Symmetric.Types;

AeadWrapper aead = new AeadWrapper();
byte[] key = aead.GenerateKey(AeadMode.XChaCha20Poly1305);
byte[] data = Encoding.UTF8.GetBytes("Hello World");
byte[] aad = Encoding.UTF8.GetBytes("record-42");
byte[] sealedMessage = aead.Seal(AeadMode.XChaCha20Poly1305, key, data, aad); // aad is optional
byte[] opened = aead.Open(AeadMode.XChaCha20Poly1305, key, sealedMessage, aad);
```

- Streaming encryption

`AeadStreamEncryptor` and `AeadStreamDecryptor` encrypt data that is too large to hold in memory, one chunk at a time. Ciphers: `Aes256Gcm`, `ChaCha20Poly1305` and `XChaCha20Poly1305`, all with a 32-byte key.

- Write `Header` first, then each encrypted chunk. The header isn't secret.
- Every chunk but the last is exactly `chunkSize` plaintext bytes (default 64 KiB, from 1 byte to 16 MiB), and encrypts to 16 bytes more. The last one, from 0 to `chunkSize` bytes, goes to `Finish`.
- The cipher and the chunk size aren't stored in the stream: the decryptor needs the same ones.
- Reordered, dropped, repeated or changed chunks fail with a `CasException`. A **truncated** stream is only detected by the decryptor's `Finish`, so don't trust the plaintext as a whole until it has returned.
- Dispose both objects with `using`, or call `encryptor.Dispose()` / `decryptor.Dispose()`: that wipes the native state, and abandons a stream that isn't finished. An instance must not be used from two threads at once.

```csharp
using System.IO;
using CasDotnetSdk.Symmetric;
using CasDotnetSdk.Symmetric.Types;

const int ChunkSize = 64 * 1024;
byte[] key = new AESWrapper().Aes256Key();
using Stream input = new MemoryStream(new byte[200_000]); // for example File.OpenRead(...)
using Stream encrypted = new MemoryStream();
using Stream decrypted = new MemoryStream();

// Fills the buffer unless the stream ends first (Stream.Read may return less).
static byte[] ReadChunk(Stream stream, int size)
{
    byte[] buffer = new byte[size];
    int count = 0, read;
    while (count < size && (read = stream.Read(buffer, count, size - count)) > 0)
    {
        count += read;
    }
    return buffer.AsSpan(0, count).ToArray();
}

using (AeadStreamEncryptor encryptor = new AeadStreamEncryptor(AeadStreamCipher.Aes256Gcm, key, ChunkSize))
{
    encrypted.Write(encryptor.Header);
    byte[] chunk = ReadChunk(input, encryptor.ChunkSize);
    while (input.Position < input.Length)
    {
        encrypted.Write(encryptor.EncryptChunk(chunk));
        chunk = ReadChunk(input, encryptor.ChunkSize);
    }
    encrypted.Write(encryptor.Finish(chunk)); // the last chunk, full or not
}

encrypted.Position = 0;
byte[] header = ReadChunk(encrypted, 7); // 7 bytes, or 19 for XChaCha20Poly1305
using (AeadStreamDecryptor decryptor = new AeadStreamDecryptor(AeadStreamCipher.Aes256Gcm, key, header, ChunkSize))
{
    byte[] chunk = ReadChunk(encrypted, decryptor.EncryptedChunkSize);
    while (encrypted.Position < encrypted.Length)
    {
        decrypted.Write(decryptor.DecryptChunk(chunk));
        chunk = ReadChunk(encrypted, decryptor.EncryptedChunkSize);
    }
    decrypted.Write(decryptor.Finish(chunk)); // throws if the stream was cut short
}
```

- AES key wrapping (AES-KW, AES-KWP)

Encrypts a key under a key-encryption key (KEK). `Wrap` / `Unwrap` (RFC 3394) take key data that is a multiple of 8 bytes, at least 16. `WrapWithPadding` / `UnwrapWithPadding` (RFC 5649) take any length from 1 byte. Unwrapping with the wrong KEK, or a changed wrapped key, throws `CasErrorCode.DecryptionFailed`.

```csharp
using System.Security.Cryptography;
using CasDotnetSdk.Symmetric;

AESWrapper aesWrapper = new AESWrapper();
AesKeyWrapWrapper keyWrap = new AesKeyWrapWrapper();
byte[] dataKey = aesWrapper.Aes256Key();

byte[] kek256 = aesWrapper.Aes256Key();
byte[] wrapped256 = keyWrap.Aes256Wrap(kek256, dataKey);
byte[] unwrapped256 = keyWrap.Aes256Unwrap(kek256, wrapped256);
byte[] padded256 = keyWrap.Aes256WrapWithPadding(kek256, dataKey);
byte[] unpadded256 = keyWrap.Aes256UnwrapWithPadding(kek256, padded256);

byte[] kek128 = aesWrapper.Aes128Key();
byte[] wrapped128 = keyWrap.Aes128Wrap(kek128, dataKey);
byte[] unwrapped128 = keyWrap.Aes128Unwrap(kek128, wrapped128);
byte[] padded128 = keyWrap.Aes128WrapWithPadding(kek128, dataKey);
byte[] unpadded128 = keyWrap.Aes128UnwrapWithPadding(kek128, padded128);

CryptographicOperations.ZeroMemory(unwrapped256); // an unwrapped key is a secret
```


### Sponges
- Ascon 128: Seal / Open (recommended)

`Ascon128Seal` encrypts with Ascon-AEAD128 under a fresh random 128-bit nonce and returns `nonce (16 bytes) || ciphertext || tag (16 bytes)`; `Ascon128Open` splits it back apart. The optional `aad` argument is authenticated, not encrypted, and must match on `Open` (`null` means empty).

```csharp
using CasDotnetSdk.Sponges;

AsconWrapper ascon = new AsconWrapper();
byte[] key = ascon.Ascon128Key();
byte[] data = Encoding.UTF8.GetBytes("Light weight encryption");
byte[] sealedMessage = ascon.Ascon128Seal(key, data);
byte[] opened = ascon.Ascon128Open(key, sealedMessage);

byte[] aad = Encoding.UTF8.GetBytes("record-42");
byte[] boundMessage = ascon.Ascon128Seal(key, data, aad);
byte[] boundOpened = ascon.Ascon128Open(key, boundMessage, aad);
```

- Ascon 128 with a caller-supplied nonce

Never reuse a nonce under the same key. The encrypt and decrypt methods take associated data as a fourth argument (`null` means empty).

```csharp
using CasDotnetSdk.Sponges;

AsconWrapper ascon = new AsconWrapper();
byte[] key = ascon.Ascon128Key();
byte[] nonce = ascon.Ascon128Nonce();
byte[] data = Encoding.UTF8.GetBytes("Light weight encryption");
byte[] encrypted = ascon.Ascon128Encrypt(nonce, key, data);
byte[] decrypted = ascon.Ascon128Decrypt(nonce, key, encrypted);

byte[] aad = Encoding.UTF8.GetBytes("record-42");
byte[] nonce2 = ascon.Ascon128Nonce();
byte[] encryptedWithAad = ascon.Ascon128Encrypt(nonce2, key, data, aad);
byte[] decryptedWithAad = ascon.Ascon128Decrypt(nonce2, key, encryptedWithAad, aad);
```


- Extendable-output functions (SHAKE, cSHAKE, TurboSHAKE, KangarooTwelve, Ascon-XOF)

These hashes return as many bytes as you ask for, from 1 to 1 MiB (`XofWrapper.MaxOutputLength`). A shorter output is a prefix of a longer one for the same input. An optional customization string separates different uses: the same data under two strings gives unrelated outputs.

```csharp
using CasDotnetSdk.Sponges;

XofWrapper xof = new XofWrapper();
byte[] data = Encoding.UTF8.GetBytes("Hash me to any length");
byte[] customization = Encoding.UTF8.GetBytes("my-app session id");

byte[] shake128 = xof.Shake128(data, 32);
byte[] shake256 = xof.Shake256(data, 64);
byte[] turbo128 = xof.TurboShake128(data, 32);
byte[] turbo256 = xof.TurboShake256(data, 64);
byte[] asconXof = xof.AsconXof128(data, 32);

// These take an optional customization string (Ascon-CXOF128: at most 256 bytes).
byte[] cshake128 = xof.CShake128(data, 32, customization);
byte[] cshake256 = xof.CShake256(data, 64, customization);
byte[] kt128 = xof.Kt128(data, 32, customization);
byte[] kt256 = xof.Kt256(data, 64, customization);
byte[] asconCxof = xof.AsconCxof128(data, 32, customization);
```

`CShake128` / `CShake256` also take a `functionName` as the last argument. It is reserved for functions NIST defines on cSHAKE, such as KMAC: leave it out.


### Asymmetric
- RSA

`GetKeyPair` accepts a key size of `2048`, `3072` or `4096` bits; anything else throws `ArgumentOutOfRangeException`. Keys are returned as PEM strings.

`SignPss` and `VerifyPss` use RSASSA-PSS with SHA-256, MGF1-SHA-256 and a 32-byte random salt (PS256). **Prefer them for new code.** PSS signatures are randomized, so signing the same message twice gives two different signatures that both verify. They interoperate with standard PS256 implementations, such as .NET's `RSA.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss)`.

`Sign` and `Verify` use RSASSA-PKCS1-v1_5 with SHA-256 (RS256), for interoperating with RS256 systems. The signatures verify with standard RS256 verifiers, such as .NET's `RSA.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)`.

All four take the message itself: it is hashed inside the library. A PSS signature doesn't verify with `Verify`, and an RS256 signature doesn't verify with `VerifyPss`.

```csharp
using CasDotnetSdk.Asymmetric;
using CasDotnetSdk.Asymmetric.Types;

RSAWrapper rsa = new RSAWrapper();
RsaKeyPairResult keyPair = rsa.GetKeyPair(4096);
byte[] data = Encoding.UTF8.GetBytes("Sign this with RSA");

// RSASSA-PSS (PS256), recommended for new code.
byte[] pssSignature = rsa.SignPss(keyPair.PrivateKey, data);
bool isPssValid = rsa.VerifyPss(keyPair.PublicKey, data, pssSignature);

// RSASSA-PKCS1-v1_5 (RS256), for RS256 interoperability.
byte[] signature = rsa.Sign(keyPair.PrivateKey, data);
bool isValid = rsa.Verify(keyPair.PublicKey, data, signature);
```


### Signatures
- ED25519

The signer keeps the 32-byte `SigningKey`; verifiers only need the 32-byte public key (`VerifyingKey`, also returned as `PublicKey` by `SignBytes`). Verify with `VerifyWithPublicKeyBytes`. Verification is strict: non-canonical signatures, small-order R components and small-order public keys are rejected.

```csharp
using CasDotnetSdk.Signatures;
using CasDotnetSdk.Signatures.Types;

ED25519Wrapper ed25519Wrapper = new ED25519Wrapper();
Ed25519KeyPairResult keyPair = ed25519Wrapper.GetKeyPair();
byte[] data = Encoding.UTF8.GetBytes("Sign this with Ed25519");
Ed25519ByteSignatureResult signature = ed25519Wrapper.SignBytes(keyPair.SigningKey, data);

// Verify with the signer's public key.
bool isValid = ed25519Wrapper.VerifyWithPublicKeyBytes(keyPair.VerifyingKey, signature.Signature, data);
```

`VerifyBytes(signingKey, signature, data)` is obsolete: it takes the signing key, so a verifier would have to hold it. It gives the same (strict) result as `VerifyWithPublicKeyBytes` and will be removed in a future major version.

```csharp
// Obsolete (compiler warning CS0618): use VerifyWithPublicKeyBytes instead.
bool isValidWithSigningKey = ed25519Wrapper.VerifyBytes(keyPair.SigningKey, signature.Signature, data);
```


- ECDSA (P-256, P-384, P-521, secp256k1)

The curve sets the hash: SHA-256 for P-256 and secp256k1, SHA-384 for P-384, SHA-512 for P-521. Pass the message itself, not a digest. Keys are PEM strings (PKCS#8 private, SPKI public) that .NET's `ImportFromPem` and OpenSSL read. `Sign` / `Verify` use the fixed-size `r || s` encoding (JOSE, WebCrypto, .NET); `SignDer` / `VerifyDer` use ASN.1 DER (X.509, TLS, OpenSSL). ECDSA is not post-quantum.

```csharp
using CasDotnetSdk.Asymmetric.Types;
using CasDotnetSdk.Signatures;

ECDSAWrapper ecdsa = new ECDSAWrapper();
EllipticCurveKeyPair keyPair = ecdsa.GenerateKeyPair(EllipticCurve.P256);
byte[] data = Encoding.UTF8.GetBytes("Sign this with ECDSA");

byte[] signature = ecdsa.Sign(EllipticCurve.P256, keyPair.PrivateKey, data);
bool isValid = ecdsa.Verify(EllipticCurve.P256, keyPair.PublicKey, data, signature);

byte[] derSignature = ecdsa.SignDer(EllipticCurve.P256, keyPair.PrivateKey, data);
bool isDerValid = ecdsa.VerifyDer(EllipticCurve.P256, keyPair.PublicKey, data, derSignature);
```

On secp256k1, `Verify` and `VerifyDer` accept two forms of every signature (low-S and high-S), so someone else can turn a valid signature into a different valid one. Bitcoin and Ethereum only allow low-S. Enforce that with the `LowS` methods; `Sign` and `SignDer` always produce it.

```csharp
using CasDotnetSdk.Asymmetric.Types;
using CasDotnetSdk.Signatures;

ECDSAWrapper ecdsa = new ECDSAWrapper();
EllipticCurveKeyPair keyPair = ecdsa.GenerateKeyPair(EllipticCurve.Secp256k1);
byte[] data = Encoding.UTF8.GetBytes("Sign this with ECDSA");
byte[] signature = ecdsa.Sign(EllipticCurve.Secp256k1, keyPair.PrivateKey, data);
byte[] derSignature = ecdsa.SignDer(EllipticCurve.Secp256k1, keyPair.PrivateKey, data);

bool isValid = ecdsa.VerifySecp256k1LowS(keyPair.PublicKey, data, signature);
bool isDerValid = ecdsa.VerifySecp256k1LowSDer(keyPair.PublicKey, data, derSignature);
```


### Post-Quantum Signatures
- SLH-DSA (SLH-DSA-SHAKE-128f, FIPS 205)
- ML-DSA (ML-DSA-65, FIPS 204)

SLH-DSA-SHAKE-128f signatures are deterministic and use an empty context. The signing key is
64 bytes, the verification key is 32 bytes and the signature is 17,088 bytes.

```csharp
using CasDotnetSdk.PQC;
using CasDotnetSdk.PQC.Types;

SLHDSAWrapper slhdsa = new SLHDSAWrapper();
SLHDSAKeyPair keyPair = slhdsa.GenerateSigningAndVerificationKey();
byte[] message = Encoding.UTF8.GetBytes("Sign this with SLH-DSA");
byte[] signature = slhdsa.Sign(keyPair.SigningKey, message);
bool isValid = slhdsa.Verify(keyPair.VerificationKey, signature, message);
```

ML-DSA-65 signatures are deterministic and use an empty context. The signing key is the
32-byte private seed; the verification key is 1952 bytes and the signature is 3309 bytes.

```csharp
using CasDotnetSdk.PQC;
using CasDotnetSdk.PQC.Types;

MLDSAWrapper mldsa = new MLDSAWrapper();
MLDSAKeyPair keyPair = mldsa.GenerateSigningAndVerificationKey();
byte[] message = Encoding.UTF8.GetBytes("Sign this with ML-DSA");

// Sign with the signing (seed) key...
byte[] signature = mldsa.Sign(keyPair.SigningKey, message);
// ...and verify with the verification (public) key.
bool isValid = mldsa.Verify(keyPair.VerificationKey, signature, message);
```


Both wrappers take a parameter set; without one they use the sets above. An instance uses its set for every call, and keys and signatures are not interchangeable between sets.

- `MLDSAParameterSet`: `MLDSA44`, `MLDSA65` (default), `MLDSA87`
- `SLHDSAParameterSet`: `Sha2_128s` to `Sha2_256f` and `Shake_128s` to `Shake_256f` (default `Shake_128f`). The `s` sets have smaller signatures and are much slower to sign with.

`Sign` and `Verify` also take a context string of up to 255 bytes. It binds a signature to one use of the key: verification fails under any other context.

```csharp
using CasDotnetSdk.PQC;
using CasDotnetSdk.PQC.Types;

byte[] message = Encoding.UTF8.GetBytes("Pay 10 to Alice");
byte[] context = Encoding.UTF8.GetBytes("payments v1");

MLDSAWrapper mldsa87 = new MLDSAWrapper(MLDSAParameterSet.MLDSA87);
MLDSAKeyPair mldsaKeys = mldsa87.GenerateSigningAndVerificationKey();
byte[] mldsaSignature = mldsa87.Sign(mldsaKeys.SigningKey, message, context);
bool isMldsaValid = mldsa87.Verify(mldsaKeys.VerificationKey, mldsaSignature, message, context);

SLHDSAWrapper slhdsa192 = new SLHDSAWrapper(SLHDSAParameterSet.Sha2_192f);
SLHDSAKeyPair slhdsaKeys = slhdsa192.GenerateSigningAndVerificationKey();
byte[] slhdsaSignature = slhdsa192.Sign(slhdsaKeys.SigningKey, message, context);
bool isSlhdsaValid = slhdsa192.Verify(slhdsaKeys.VerificationKey, slhdsaSignature, message, context);
```


### Post-Quantum Key Encapsulation
- ML-KEM (ML-KEM-1024, FIPS 203)

The holder of the public key receives a ciphertext; both parties derive the same 32-byte
shared secret. The secret (decapsulation) key is 3168 bytes, the public (encapsulation) key
and the ciphertext are 1568 bytes each.

```csharp
using CasDotnetSdk.PQC;
using CasDotnetSdk.PQC.Types;

MLKEMWrapper mlkem = new MLKEMWrapper();
MLKemKeyPair keyPair = mlkem.GenerateKeyPair();

// Sender encapsulates to the recipient's public key.
MLKemEncapsulateResult encapsulated = mlkem.Encapsulate(keyPair.PublicKey);
byte[] senderSharedSecret = encapsulated.SharedSecret;

// Recipient decapsulates the ciphertext with their secret key.
byte[] recipientSharedSecret = mlkem.Decapsulate(keyPair.SecretKey, encapsulated.Ciphertext);
// senderSharedSecret and recipientSharedSecret are equal.
```


Pass an `MLKEMParameterSet` (`MLKEM512`, `MLKEM768` or `MLKEM1024`, the default) to use another set. Both parties must use the same one.

```csharp
using CasDotnetSdk.PQC;
using CasDotnetSdk.PQC.Types;

MLKEMWrapper mlkem768 = new MLKEMWrapper(MLKEMParameterSet.MLKEM768);
MLKemKeyPair keyPair = mlkem768.GenerateKeyPair();
MLKemEncapsulateResult encapsulated = mlkem768.Encapsulate(keyPair.PublicKey);
byte[] sharedSecret = mlkem768.Decapsulate(keyPair.SecretKey, encapsulated.Ciphertext);
```

- X-Wing (X25519 + ML-KEM-768)

A hybrid: the shared secret stays safe if either X25519 or ML-KEM-768 is broken. It is used exactly like ML-KEM. The secret key is 32 bytes, the public key 1216 and the ciphertext 1120. X-Wing is still an IETF draft, so a later version could change the format.

```csharp
using CasDotnetSdk.PQC;
using CasDotnetSdk.PQC.Types;

XWingWrapper xwing = new XWingWrapper();
MLKemKeyPair keyPair = xwing.GenerateKeyPair();
MLKemEncapsulateResult encapsulated = xwing.Encapsulate(keyPair.PublicKey);
byte[] sharedSecret = xwing.Decapsulate(keyPair.SecretKey, encapsulated.Ciphertext);
// encapsulated.SharedSecret and sharedSecret are equal.
```


### Key Exchange
- X25519

Each party generates a key pair, swaps public keys, and computes the same shared secret.

```csharp
using CasDotnetSdk.KeyExchange;
using CasDotnetSdk.KeyExchange.Types;

X25519Wrapper x25519 = new X25519Wrapper();
X25519SecretPublicKey alice = x25519.GenerateSecretAndPublicKey();
X25519SecretPublicKey bob = x25519.GenerateSecretAndPublicKey();

X25519SharedSecret aliceShared = x25519.GenerateSharedSecret(alice.SecretKey, bob.PublicKey);
X25519SharedSecret bobShared = x25519.GenerateSharedSecret(bob.SecretKey, alice.PublicKey);
// aliceShared.SharedSecret and bobShared.SharedSecret are equal.
byte[] sharedSecret = aliceShared.SharedSecret;
```


- ECDH (P-256, P-384, P-521, secp256k1)

Keys are PEM strings, as for ECDSA, but don't use one key pair for both. The shared secret isn't uniformly random, so derive a key from it with HKDF. ECDH is not post-quantum: prefer X-Wing or ML-KEM for new designs.

```csharp
using CasDotnetSdk.Asymmetric.Types;
using CasDotnetSdk.KDF;
using CasDotnetSdk.KeyExchange;

ECDHWrapper ecdh = new ECDHWrapper();
EllipticCurveKeyPair alice = ecdh.GenerateKeyPair(EllipticCurve.P256);
EllipticCurveKeyPair bob = ecdh.GenerateKeyPair(EllipticCurve.P256);

byte[] aliceShared = ecdh.GenerateSharedSecret(EllipticCurve.P256, alice.PrivateKey, bob.PublicKey);
byte[] bobShared = ecdh.GenerateSharedSecret(EllipticCurve.P256, bob.PrivateKey, alice.PublicKey);
// aliceShared and bobShared are equal.
byte[] key = new HkdfWrapper().DeriveSha256(aliceShared, 32, info: Encoding.UTF8.GetBytes("my-app v1 encryption key"));
```


### Key Derivation
- HKDF (SHA-256, SHA-384, SHA-512)

HKDF (RFC 5869) turns a secret that is already random, such as a shared secret, into one or more keys. It is not for passwords: use a password hasher. Give each key its own `info`.

- `outputLength`: bytes to derive, from 1 to 8160 (SHA-256), 12240 (SHA-384) or 16320 (SHA-512)
- `salt`: optional, not secret; `null` means none
- `info`: optional context; `null` means empty

```csharp
using CasDotnetSdk.KDF;
using CasDotnetSdk.Randomness;

HkdfWrapper hkdf = new HkdfWrapper();
RandomBytesWrapper random = new RandomBytesWrapper();
byte[] sharedSecret = random.GetBytes(32); // for example from X25519, ECDH or ML-KEM
byte[] salt = random.GetBytes(32);

// One call: extract and expand.
byte[] encryptionKey = hkdf.DeriveSha256(sharedSecret, 32, salt, Encoding.UTF8.GetBytes("encryption"));
byte[] key384 = hkdf.DeriveSha384(sharedSecret, 32, salt, Encoding.UTF8.GetBytes("encryption"));
byte[] key512 = hkdf.DeriveSha512(sharedSecret, 32, salt, Encoding.UTF8.GetBytes("encryption"));

// Or extract once and expand several keys.
byte[] prk = hkdf.ExtractSha256(sharedSecret, salt);
byte[] sendKey = hkdf.ExpandSha256(prk, 32, Encoding.UTF8.GetBytes("send"));
byte[] receiveKey = hkdf.ExpandSha256(prk, 32, Encoding.UTF8.GetBytes("receive"));

byte[] expanded384 = hkdf.ExpandSha384(hkdf.ExtractSha384(sharedSecret, salt), 32);
byte[] expanded512 = hkdf.ExpandSha512(hkdf.ExtractSha512(sharedSecret, salt), 32);
```

- ANSI X9.63 KDF

For protocols that require it, such as ECIES. Prefer HKDF otherwise.

```csharp
using CasDotnetSdk.KDF;
using CasDotnetSdk.Randomness;

X963KdfWrapper x963 = new X963KdfWrapper();
byte[] sharedSecret = new RandomBytesWrapper().GetBytes(32); // for example from ECDH
byte[] sharedInfo = Encoding.UTF8.GetBytes("ecies");
byte[] key256 = x963.DeriveSha256(sharedSecret, 32, sharedInfo); // sharedInfo is optional
byte[] key512 = x963.DeriveSha512(sharedSecret, 32, sharedInfo);
```


### Random Bytes
`GetBytes` returns from 0 to 1 MiB (`RandomBytesWrapper.MaxLength`) of random bytes from the operating system, for example for an HMAC key. .NET's `RandomNumberGenerator.GetBytes` is just as suitable.

```csharp
using CasDotnetSdk.Randomness;

byte[] key = new RandomBytesWrapper().GetBytes(32);
```


### Hashers
- SHA3 256 / 512

```csharp
using CasDotnetSdk.Hashers;

SHAWrapper shaWrapper = new SHAWrapper();
byte[] data = Encoding.UTF8.GetBytes("newShaToHash");
byte[] sha256 = shaWrapper.Hash256(data);
byte[] sha512 = shaWrapper.Hash512(data);
bool isValid256 = shaWrapper.Verify256(data, sha256);
bool isValid512 = shaWrapper.Verify512(data, sha512);
```

`null` and an empty array are both hashed as the empty message (the NIST `Len = 0` digest), so they give the same result. The expected hash passed to `Verify256` / `Verify512` must not be `null`.

```csharp
byte[] emptySha256 = shaWrapper.Hash256(null);
bool sameAsEmpty = emptySha256.SequenceEqual(shaWrapper.Hash256(Array.Empty<byte>())); // true
bool isEmptyValid = shaWrapper.Verify256(null, emptySha256); // true
```

- SHA-2 256 / 512 (SHA-256 / SHA-512)

`SHA2Wrapper` is FIPS 180-4 SHA-2; `SHAWrapper` above is SHA-3. The two give different digests for the same input. `null` input works the same way as in `SHAWrapper`.

```csharp
using CasDotnetSdk.Hashers;

SHA2Wrapper sha2Wrapper = new SHA2Wrapper();
byte[] data = Encoding.UTF8.GetBytes("newSha2ToHash");
byte[] sha256 = sha2Wrapper.Hash256(data);
byte[] sha512 = sha2Wrapper.Hash512(data);
bool isValid256 = sha2Wrapper.Verify256(data, sha256);
bool isValid512 = sha2Wrapper.Verify512(data, sha512);
```

- Other SHA-2 and SHA-3 widths, and Ascon-Hash256

`null` input works the same way as above, and `Verify*` compares in constant time.

```csharp
using CasDotnetSdk.Hashers;

byte[] data = Encoding.UTF8.GetBytes("Other digest lengths");

SHA2Wrapper sha2 = new SHA2Wrapper();
byte[] sha224 = sha2.Hash224(data);
byte[] sha384 = sha2.Hash384(data);
byte[] sha512T224 = sha2.Hash512Truncated224(data); // SHA-512/224
byte[] sha512T256 = sha2.Hash512Truncated256(data); // SHA-512/256
bool sha2Valid = sha2.Verify224(data, sha224) && sha2.Verify384(data, sha384)
    && sha2.Verify512Truncated224(data, sha512T224) && sha2.Verify512Truncated256(data, sha512T256);

SHAWrapper sha3 = new SHAWrapper();
byte[] sha3_224 = sha3.Hash224(data);
byte[] sha3_384 = sha3.Hash384(data);
bool sha3Valid = sha3.Verify224(data, sha3_224) && sha3.Verify384(data, sha3_384);

AsconHashWrapper ascon = new AsconHashWrapper();
byte[] asconHash = ascon.Hash256(data);
bool asconValid = ascon.Verify256(data, asconHash);
```

- Blake2 256 / 512

```csharp
Blake2Wrapper blake2 = new Blake2Wrapper();
byte[] data = Encoding.UTF8.GetBytes("BlakeToHash");
byte[] blake256 = blake2.Hash256(data);
byte[] blake512 = blake2.Hash512(data);
bool isValid256 = blake2.Verify256(blake256, data);
bool isValid512 = blake2.Verify512(blake512, data);
```

- HMAC

`HmacSignBytes` is HMAC-SHA-256. The other methods name their hash. Use a random key as long as the tag, and always check a tag with the verify method, which compares in constant time.

```csharp
using CasDotnetSdk.Hashers;
using CasDotnetSdk.Randomness;

HmacWrapper hmacWrapper = new HmacWrapper();
byte[] key = new RandomBytesWrapper().GetBytes(64);
byte[] message = Encoding.UTF8.GetBytes("C#IsASuperDuperLanguage");
byte[] signature = hmacWrapper.HmacSignBytes(key, message);
bool isValid = hmacWrapper.HmacVerifyBytes(key, message, signature);

byte[] sha384 = hmacWrapper.HmacSha384SignBytes(key, message);
bool isValid384 = hmacWrapper.HmacSha384VerifyBytes(key, message, sha384);
byte[] sha512 = hmacWrapper.HmacSha512SignBytes(key, message);
bool isValid512 = hmacWrapper.HmacSha512VerifyBytes(key, message, sha512);
byte[] sha3_256 = hmacWrapper.HmacSha3256SignBytes(key, message);
bool isValidSha3_256 = hmacWrapper.HmacSha3256VerifyBytes(key, message, sha3_256);
byte[] sha3_384 = hmacWrapper.HmacSha3384SignBytes(key, message);
bool isValidSha3_384 = hmacWrapper.HmacSha3384VerifyBytes(key, message, sha3_384);
byte[] sha3_512 = hmacWrapper.HmacSha3512SignBytes(key, message);
bool isValidSha3_512 = hmacWrapper.HmacSha3512VerifyBytes(key, message, sha3_512);
```

- AES-CMAC

A 16-byte tag under an AES-128 or AES-256 key.

```csharp
using CasDotnetSdk.Hashers;
using CasDotnetSdk.Symmetric;

CmacWrapper cmac = new CmacWrapper();
AESWrapper aesWrapper = new AESWrapper();
byte[] message = Encoding.UTF8.GetBytes("Authenticate this");

byte[] key128 = aesWrapper.Aes128Key();
byte[] tag128 = cmac.Aes128CmacSign(key128, message);
bool isValid128 = cmac.Aes128CmacVerify(key128, message, tag128);

byte[] key256 = aesWrapper.Aes256Key();
byte[] tag256 = cmac.Aes256CmacSign(key256, message);
bool isValid256 = cmac.Aes256CmacVerify(key256, message, tag256);
```

- Hasher factory

`HasherFactory` returns an `IHasherBase` so the algorithm can be picked at runtime.

```csharp
IHasherBase hasher = HasherFactory.Get(IHasherType.Blake2); // or IHasherType.SHA (SHA-3), IHasherType.SHA2
byte[] hashed = hasher.Hash512(Encoding.UTF8.GetBytes("Factory hashing"));
```


### Password Hashers
Every password hasher hashes the full UTF-8 encoding of the password, so a `'\0'` inside it is hashed too instead of ending the password. A `null` password throws `ArgumentNullException`, and an empty one (or a string with an unpaired surrogate) throws `ArgumentException`. A cost parameter outside its range throws `ArgumentOutOfRangeException` before anything is hashed; each wrapper exposes its limits as constants (for example `Argon2Wrapper.MaxMemoryCostMiB`).

- Argon2

```csharp
using CasDotnetSdk.PasswordHashers;

Argon2Wrapper argon2Wrapper = new Argon2Wrapper();
string password = "DoNotDoThisWithMe!@#";
string hashed = argon2Wrapper.HashPassword(password); // Argon2id, 19 MiB, 2 iterations, parallelism 1
bool isValid = argon2Wrapper.Verify(hashed, password);
```

Set the cost with `HashPasswordWithParameters`. Higher values are slower and harder to brute force.
- `memoryCost`: memory to use, in **MiB** (the native layer multiplies by 1024 to get KiB). `HashPassword` uses `19`; from `19` to `4096` (4 GiB)
- `iterations`: number of passes (time cost). `HashPassword` uses `2`; from `1` to `10`
- `parallelism`: number of threads (lanes). `HashPassword` uses `1`; from `1` to `16`

```csharp
using CasDotnetSdk.PasswordHashers;

Argon2Wrapper argon2Wrapper = new Argon2Wrapper();
string password = "DoNotDoThisWithMe!@#";
int memoryCost = 64; // 64 MiB
int iterations = 3;
int parallelism = 1;
string hashed = argon2Wrapper.HashPasswordWithParameters(memoryCost, iterations, parallelism, password);
bool isValid = argon2Wrapper.Verify(hashed, password);
```

Derive an AES key from a password and a salt with Argon2id (19 MiB, 2 iterations, parallelism 1). `GenerateSalt` returns 16 random bytes; the salt is not secret, so store it next to the ciphertext. The same password and salt always give the same key, so you can derive it again to decrypt. The salt must be at least 16 bytes (`Argon2Wrapper.MinSaltLength`); a shorter one throws `ArgumentException`.

```csharp
using CasDotnetSdk.PasswordHashers;
using CasDotnetSdk.Symmetric;

Argon2Wrapper argon2Wrapper = new Argon2Wrapper();
AESWrapper aesWrapper = new AESWrapper();
string password = "DoNotDoThisWithMe!@#";
byte[] salt = argon2Wrapper.GenerateSalt(); // store this with the ciphertext

byte[] aes256Key = argon2Wrapper.DeriveAES256Key(password, salt); // 32 bytes
byte[] nonce = aesWrapper.GenerateAESNonce();
byte[] encrypted = aesWrapper.Aes256Encrypt(nonce, aes256Key, Encoding.UTF8.GetBytes("Secret message"));

// Later: derive the same key from the password and the stored salt.
byte[] sameKey = argon2Wrapper.DeriveAES256Key(password, salt);
byte[] decrypted = aesWrapper.Aes256Decrypt(nonce, sameKey, encrypted);

byte[] aes128Key = argon2Wrapper.DeriveAES128Key(password, salt); // 16 bytes
```

`DeriveAES256Key(string)` and `DeriveAES128Key(string)` without a salt are `[Obsolete]`: they use a random salt and throw it away, so the key can never be derived again. Use the salted overloads above.

```csharp
#pragma warning disable CS0618
byte[] oneTimeAes256Key = argon2Wrapper.DeriveAES256Key("DoNotDoThisWithMe!@#"); // 32 bytes, can't be re-derived
byte[] oneTimeAes128Key = argon2Wrapper.DeriveAES128Key("DoNotDoThisWithMe!@#"); // 16 bytes, can't be re-derived
#pragma warning restore CS0618
```

- SCrypt

```csharp
using CasDotnetSdk.PasswordHashers;

SCryptWrapper scrypt = new SCryptWrapper();
string password = "SCryptPasswordHash!@#$";
string hashed = scrypt.HashPassword(password);
bool isValid = scrypt.Verify(hashed, password);
```

Set the cost with `HashPasswordWithParameters`. Every parameter has a default. Memory use is about 128 × `blockSize` × 2^`cpuCost` bytes.
- `cpuCost`: CPU/memory cost as log2(N), default `17` (N = 131072); from `10` to `20`, and less than 16 × `blockSize` (so at most `15` when `blockSize` is `1`)
- `blockSize`: block size (r), default `8`; from `1` to `32`
- `parallelism`: parallelization (p), default `1`; from `1` to `16`

```csharp
using CasDotnetSdk.PasswordHashers;

SCryptWrapper scrypt = new SCryptWrapper();
string password = "SCryptPasswordHash!@#$";
string hashed = scrypt.HashPasswordWithParameters(password, cpuCost: 16, blockSize: 8, parallelism: 2);
bool isValid = scrypt.Verify(hashed, password);
```

- BCrypt

bcrypt only uses the first 72 bytes of a password, so `BcryptWrapper` rejects a password longer than **72 UTF-8 bytes** (`BcryptWrapper.MaxPasswordBytes`) with `ArgumentException` instead of truncating it. The limit counts bytes, not characters: `"é"` is 2 bytes. Use Argon2 or SCrypt for longer passphrases.

```csharp
using CasDotnetSdk.PasswordHashers;

BcryptWrapper bcrypt = new BcryptWrapper();
string password = "BCryptPasswordHasher!@#$%";
string hashed = bcrypt.HashPassword(password);
bool isValid = bcrypt.Verify(hashed, password);
```

Set the cost with `HashPasswordWithParameters`. `cost` is the log2 work factor, so each +1 doubles the hashing time. Default `12`, from `10` to `16`. `Verify` also refuses a stored hash whose cost is above `16`.

```csharp
using CasDotnetSdk.PasswordHashers;

BcryptWrapper bcrypt = new BcryptWrapper();
string password = "BCryptPasswordHasher!@#$%";
uint cost = 14;
string hashed = bcrypt.HashPasswordWithParameters(password, cost);
bool isValid = bcrypt.Verify(hashed, password);
```

- yescrypt

The password hash in `/etc/shadow` on current Debian, Fedora and Arch. Hashes are `$y$` strings that verify there too.

```csharp
using CasDotnetSdk.PasswordHashers;

YescryptWrapper yescrypt = new YescryptWrapper();
string password = "YescryptPassword!@#$";
string hashed = yescrypt.HashPassword(password);
bool isValid = yescrypt.Verify(hashed, password);
```

Set the cost with `HashPasswordWithParameters`. Every parameter has a default. Memory use is about 128 × `blockSize` × 2^`cpuCost` bytes (16 MiB by default).
- `cpuCost`: CPU/memory cost as log2(N), default `12` (N = 4096); from `10` to `20`
- `blockSize`: block size (r), default `32`; from `1` to `32`
- `parallelism`: parallelization (p), default `1`; from `1` to `16`

```csharp
using CasDotnetSdk.PasswordHashers;

YescryptWrapper yescrypt = new YescryptWrapper();
string password = "YescryptPassword!@#$";
string hashed = yescrypt.HashPasswordWithParameters(password, cpuCost: 14, blockSize: 32, parallelism: 1);
bool isValid = yescrypt.Verify(hashed, password);
```

- PBKDF2

Derives a key from a password. Use it for interoperability or when a policy requires it; otherwise prefer Argon2, which is harder to attack with GPUs. It returns a key, not a hash string, so it isn't in `PasswordHasherFactory`.

`DeriveSha256`, `DeriveSha384` and `DeriveSha512` give the same keys as .NET's `Rfc2898DeriveBytes`, WebCrypto and OpenSSL. `Derive` uses HMAC-SHA3-256 and always returns 32 bytes. Without a salt they generate one and return it with the key: store the salt as it is, together with the iteration count.
- `iterations`: at least `600000` (`Pbkdf2Wrapper.MinIterations`), the default
- `keyLength`: bytes to derive, default `32`; from `1` to `1024`
- `salt`: at least 16 bytes

```csharp
using CasDotnetSdk.PasswordHashers;
using CasDotnetSdk.PasswordHashers.Types;

Pbkdf2Wrapper pbkdf2 = new Pbkdf2Wrapper();
string password = "Pbkdf2Password!@#$";
int iterations = 700_000;

Pbkdf2Result derived = pbkdf2.DeriveSha256(password, iterations, keyLength: 32);
byte[] sameKey = pbkdf2.DeriveSha256(password, iterations, 32, derived.Salt); // equals derived.Key

Pbkdf2Result derived384 = pbkdf2.DeriveSha384(password);
Pbkdf2Result derived512 = pbkdf2.DeriveSha512(password);
Pbkdf2Result derivedSha3 = pbkdf2.Derive(password);
byte[] sameSha3Key = pbkdf2.Derive(password, Pbkdf2Wrapper.MinIterations, derivedSha3.Salt);
```

- Password hasher factory

`PasswordHasherFactory` returns an `IPasswordHasherBase` (default cost) so the algorithm can be picked at runtime.

```csharp
using CasDotnetSdk.PasswordHashers;

IPasswordHasherBase hasher = PasswordHasherFactory.Get(PasswordHasherType.Argon2); // or BCrypt, SCrypt, Yescrypt
string hashed = hasher.HashPassword("FactoryPassword!@#");
bool isValid = hasher.Verify(hashed, "FactoryPassword!@#");
```


### Hybrid Encryption
- HPKE

```csharp
using CasDotnetSdk.Hybrid;
using CasDotnetSdk.Hybrid.Types;

HpkeWrapper hpke = new HpkeWrapper();
HpkeKeyPairResult keyPair = hpke.GenerateKeyPair();
byte[] plaintext = Encoding.UTF8.GetBytes("What is that? A New Router that I see?");
HpkeEncryptResult encrypted = hpke.Encrypt(plaintext, keyPair.PublicKey, keyPair.InfoStr);
byte[] decrypted = hpke.Decrypt(encrypted.Ciphertext, keyPair.PrivateKey, encrypted.EncappedKey, encrypted.Tag, keyPair.InfoStr);
```

`infoStr` is RFC 9180 application context that both sides agree on (at most 65,530 bytes), such as a protocol name and version. It is not part of the key pair: `GenerateKeyPair` fills `InfoStr` with a random value for convenience, but any bytes both sides agree on work, and the recipient needs the same bytes to decrypt. The optional `aad` argument binds the ciphertext to associated data, such as a record id or a header, that is authenticated but not encrypted. Decryption fails unless the recipient passes the same `aad`:

```csharp
byte[] aad = Encoding.UTF8.GetBytes("record-42");
HpkeEncryptResult bound = hpke.Encrypt(plaintext, keyPair.PublicKey, keyPair.InfoStr, aad);
byte[] opened = hpke.Decrypt(bound.Ciphertext, keyPair.PrivateKey, bound.EncappedKey, bound.Tag, keyPair.InfoStr, aad);
```


### Compression
- ZSTD

`level` ranges from `0` to `22` (`0` selects zstd's default); anything else throws `ArgumentOutOfRangeException`. Lower levels are faster; higher levels compress better. Decompression needs no level.

Decompression output is limited, so a small malicious frame can't exhaust memory. Output over the limit throws a `CasException` with `CasErrorCode.DecompressionLimitExceeded`.

- `Decompress(data)` allows up to 64 MiB of output.
- `Decompress(data, maxOutputSize)` allows up to `maxOutputSize` bytes. It must be greater than `0` (otherwise `ArgumentOutOfRangeException`) and can be above 64 MiB, up to `int.MaxValue`. Set it no higher than the largest output you expect from the data's source.

```csharp
using CasDotnetSdk.Compression;
using CasDotnetSdk.Helpers;

ZSTDWrapper zstd = new ZSTDWrapper();
byte[] data = Encoding.UTF8.GetBytes("Compress this text, compress this text, compress this text");
byte[] compressed = zstd.Compress(data, 3);

// Up to 64 MiB of output.
byte[] decompressed = zstd.Decompress(compressed);

// Up to a limit you choose, here 1 MiB.
try
{
    byte[] limited = zstd.Decompress(compressed, 1024 * 1024);
}
catch (CasException ex) when (ex.ErrorCode == CasErrorCode.DecompressionLimitExceeded)
{
    // The data would decompress to more than 1 MiB.
}
```


### Error Handling
A failure in the native library throws a `CasException`. `ErrorCode` gives the failure category, and `RawErrorCode` keeps the native code. A code this SDK version doesn't recognize maps to `CasErrorCode.Unknown`, never to `Success`. `CasErrorCode.RngFailed` means the operating system's random number generator failed while generating a key, nonce or salt; the native library reports it instead of crashing.

```csharp
using CasDotnetSdk.Helpers;

try
{
    byte[] decrypted = aesWrapper.Aes256Decrypt(nonce, key, tamperedCiphertext);
}
catch (CasException ex)
{
    Console.WriteLine($"{ex.ErrorCode} ({ex.RawErrorCode}): {ex.Message}");
}
```


### Handling Secrets
Keys, shared secrets and decrypted plaintexts come back as ordinary `byte[]` arrays. The native library wipes its own copies, but the garbage collector doesn't wipe managed memory, so a secret stays in the process until it is overwritten. To keep that window short:

- Keep keys and secrets in `byte[]`, not `string`: a `string` can't be cleared and may be interned or copied. Encode text only at the edge, as the examples do with `Encoding.UTF8.GetBytes`.
- Clear each secret with `CryptographicOperations.ZeroMemory` as soon as you are done with it, in a `finally` so an exception doesn't skip it.
- The password hashers take the password as a `string`. They clear their own UTF-8 copy after the native call, but the `string` itself can't be wiped, so drop references to it as soon as hashing or verification is done.

```csharp
using System.Security.Cryptography;
using CasDotnetSdk.Symmetric;

AESWrapper aesWrapper = new AESWrapper();
byte[] key = aesWrapper.Aes256Key();
byte[] decrypted = Array.Empty<byte>();
try
{
    byte[] nonce = aesWrapper.GenerateAESNonce();
    byte[] encrypted = aesWrapper.Aes256Encrypt(nonce, key, Encoding.UTF8.GetBytes("Hello World"));
    decrypted = aesWrapper.Aes256Decrypt(nonce, key, encrypted);
    // use decrypted ...
}
finally
{
    CryptographicOperations.ZeroMemory(key);
    CryptographicOperations.ZeroMemory(decrypted);
}
```
