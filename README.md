# CAS .NET SDK

[![image](https://img.shields.io/badge/Discord-5865F2?style=for-the-badge&logo=discord&logoColor=white)](https://discord.gg/UAGqKfmvUS)

> **Security alert (December 2026): post-quantum migration.** The NSA has advised an immediate move to post-quantum cryptography. This library includes every parameter set of the NIST standards ML-KEM, ML-DSA and SLH-DSA, and the X-Wing hybrid KEM. Its RSA, X25519, Ed25519, ECDSA, ECDH and HPKE functions are quantum-vulnerable. Read the [full security alert](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/blob/main/SECURITY-ALERT.md).

## Overview

CAS .NET SDK is a comprehensive cryptographic toolkit for .NET, designed to provide developers with a unified, high-level interface to industry-standard cryptographic algorithms. This library acts as an abstraction layer over the powerful RustCrypto and Dalek-Cryptography suites, enabling secure and efficient cryptographic operations through a simple .NET API.

- **Official NuGet Package:** [cas-dotnet-sdk](https://www.nuget.org/packages/cas-dotnet-sdk)

## Features
- Post-quantum key encapsulation (ML-KEM, X-Wing) and signatures (ML-DSA, SLH-DSA)
- Authenticated encryption, including streaming for large files, and AES key wrapping
- Digital signatures (RSA, Ed25519, ECDSA), key exchange (X25519, ECDH) and key derivation (HKDF)
- Hashing, extendable-output functions, HMAC and CMAC
- Password hashing (Argon2, SCrypt, BCrypt, yescrypt) with configurable cost parameters, and PBKDF2
- Seamless integration with [cas-lib](https://github.com/Cryptographic-API-Services/cas-lib) Rust FFI layer for optimal performance
- Unified interface: no need to manage multiple cryptography packages or surf disparate documentation
- Built on trusted, open-source cryptography libraries
- Cross-platform support: Windows x64, Linux x64, macOS (Apple Silicon arm64)
- Multi-framework support: .NET 6, 7, 8, 9, 10

## Documentation & References
We build on the work of leading cryptography projects. For in-depth algorithm details and implementation notes, please refer to:
- [Spin Research](https://github.com/SpinResearch)
- [Dalek-Cryptography](https://github.com/dalek-cryptography)
- [Rust Crypto](https://github.com/RustCrypto)

## Usage Examples
See practical usage and code samples in our [Examples](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/blob/main/docs/EXAMPLES.md).

## Benchmarks
A [BenchmarkDotNet](https://github.com/dotnet/BenchmarkDotNet) suite covering every algorithm lives in [`cas-dotnet-sdk-benchmarks`](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk/tree/main/cas-dotnet-sdk-benchmarks). Run it locally with `dotnet run -c Release --project cas-dotnet-sdk-benchmarks -f net10.0`; CI runs it on Linux, Windows and macOS on every push to `main` and publishes the results with the workflow run.

## Supported Frameworks / Operating Systems
We aim to provide cross-compatibility wherever possible. Test cases are run on .NET 6-10 for Windows, Linux (Ubuntu), and macOS on each pull request and release to NuGet through GitHub Actions.
- [X] .NET 6
- [X] .NET 7
- [X] .NET 8
- [X] .NET 9
- [X] .NET 10
- [X] Windows x64
- [X] Linux x64
- [X] macOS arm64 (Apple Silicon)

## Disclaimer
This SDK leverages several cryptographic crates via our core FFI [layer](https://github.com/Cryptographic-API-Services/cas-core-lib). Please note that many of these crates have not undergone formal security audits. Use this library at your own risk and always review the underlying cryptographic implementations for your security requirements.

---
For questions, support, or to contribute, join our Discord or visit the [GitHub repository](https://github.com/Cryptographic-API-Services/cas-dotnet-sdk).