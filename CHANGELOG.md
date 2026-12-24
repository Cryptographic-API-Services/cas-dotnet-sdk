# Changelog

## [2.1.0](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/compare/v2.0.2...v2.1.0) (2026-12-24)


### Added

* AES-KW and AES-KWP key wrapping ([ef36dd2](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/commit/ef36dd212f444294ca2aa595914d676e7562bdbb))
* ECDSA and ECDH on P-256, P-384, P-521 and secp256k1, with strict low-S verification ([ef36dd2](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/commit/ef36dd212f444294ca2aa595914d676e7562bdbb))
* every ML-KEM, ML-DSA and SLH-DSA parameter set, with context strings for signatures ([ef36dd2](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/commit/ef36dd212f444294ca2aa595914d676e7562bdbb))
* HKDF, ANSI X9.63 KDF and random bytes ([ef36dd2](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/commit/ef36dd212f444294ca2aa595914d676e7562bdbb))
* HMAC with SHA-384, SHA-512 and SHA-3, and AES-CMAC ([ef36dd2](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/commit/ef36dd212f444294ca2aa595914d676e7562bdbb))
* more SHA-2 and SHA-3 widths, Ascon-Hash256 and extendable-output functions ([ef36dd2](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/commit/ef36dd212f444294ca2aa595914d676e7562bdbb))
* PBKDF2 and yescrypt ([ef36dd2](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/commit/ef36dd212f444294ca2aa595914d676e7562bdbb))
* streaming AEAD encryption and decryption ([ef36dd2](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/commit/ef36dd212f444294ca2aa595914d676e7562bdbb))
* X-Wing hybrid key encapsulation ([ef36dd2](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/commit/ef36dd212f444294ca2aa595914d676e7562bdbb))
* XChaCha20-Poly1305, XAES-256-GCM, AES-SIV, AES-CCM, AES-EAX and AES-OCB3 ([ef36dd2](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/commit/ef36dd212f444294ca2aa595914d676e7562bdbb))


### Other

* bump cas-core-lib to 2.1 ([ef36dd2](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/commit/ef36dd212f444294ca2aa595914d676e7562bdbb))

## [2.0.2](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/compare/v2.0.1...v2.0.2) (2026-12-06)


### Documentation

* add post-quantum security alert ([#272](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/issues/272)) ([906968f](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/commit/906968fcf6c715d6cfdb156d0111329d0f314f45))


### Other

* add BenchmarkDotNet benchmark project ([#22](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/issues/22)) ([#249](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/issues/249)) ([389f632](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/commit/389f63270372adadf029dc67f4b2ebed61cd1c88))
* download NIST CAVP/ACVP vectors at build time and add NIST known-answer tests ([#186](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/issues/186)) ([#250](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/issues/250)) ([5a38635](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/commit/5a38635f01b43cdf19c0d9ea1c3ae8c20d977993))

## [2.0.1](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/compare/v2.0.0...v2.0.1) (2026-11-25)


### Other

* **deps:** bump the test packages and keep net6.0/net7.0 on supported versions ([#247](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/issues/247)) ([8a94915](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/commit/8a94915f1e77e68056dda316dadce2b0923462f5))

## [2.0.0](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/compare/v1.9.82...v2.0.0) (2026-11-25)


### ⚠ BREAKING CHANGES

* Aes256KeyNonceX25519DiffieHellman and Aes128KeyNonceX25519DiffieHellman are replaced by Aes256KeyFromX25519SharedSecret and Aes128KeyFromX25519SharedSecret(sharedSecret, publicKeyA, publicKeyB), which derive different keys, so peers must upgrade together. X25519Wrapper.GenerateSharedSecret throws InvalidKey for a low-order public key. RSAWrapper.Sign/Verify are RS256 over the message, so signatures from earlier versions don't verify, and GetKeyPair accepts 2048/3072/4096 only. HpkeWrapper.Encrypt/Decrypt gained an optional aad parameter (binary-breaking for compiled callers). ZSTDWrapper.Decompress throws DecompressionLimitExceeded past 64 MiB and Compress levels are 0..22. Unknown native error codes map to CasErrorCode.Unknown instead of Success.
* **password-hashers:** out-of-range cost parameters throw ArgumentOutOfRangeException; BCrypt rejects passwords over 72 UTF-8 bytes; null/empty passwords and unpaired surrogates throw ArgumentNullException/ArgumentException instead of Exception; passwords containing '\0' now hash differently and no longer verify against their prefix. Argon2Wrapper.Verify's parameter is renamed hashedPassword, and the salt-less DeriveAES*Key(string) overloads are [Obsolete].
* **signatures:** Ed25519 verification is strict everywhere, and ED25519Wrapper.VerifyBytes is [Obsolete] (CS0618).

### Added

* **aead:** add nonce-managing Seal/Open, associated data, AES-GCM-SIV and ChaCha20-Poly1305 ([#234](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/issues/234)) ([6124463](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/commit/6124463196e7ed7c868aee0d477424a3a48be945))
* bump cas-core-lib to v1.0.0 and regenerate the native bindings ([#231](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/issues/231)) ([6124463](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/commit/6124463196e7ed7c868aee0d477424a3a48be945))
* **password-hashers:** hash password bytes, enforce cost bounds and add salted Argon2 key derivation ([#237](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/issues/237)) ([6124463](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/commit/6124463196e7ed7c868aee0d477424a3a48be945))
* **signatures:** add RSA-PSS, use strict Ed25519 verification everywhere and expose the zstd output limit ([#235](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/issues/235)) ([6124463](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/commit/6124463196e7ed7c868aee0d477424a3a48be945))


### Fixed

* **rsa:** wipe the UTF-8 private-key buffer after signing, and document ML-DSA hedged signing ([#238](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/issues/238)) ([6124463](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/commit/6124463196e7ed7c868aee0d477424a3a48be945))


### Other

* add Dependabot and cargo audit, and test and pin the NuGet publish workflow ([#236](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/issues/236)) ([6124463](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/commit/6124463196e7ed7c868aee0d477424a3a48be945))
* run the PR test workflows on every pull request and pin actions to SHAs ([#230](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/issues/230)) ([6124463](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/commit/6124463196e7ed7c868aee0d477424a3a48be945))

## Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Entries are generated by [release-please](https://github.com/googleapis/release-please) from the Conventional Commit PR titles; see `release-please-config.json`.
