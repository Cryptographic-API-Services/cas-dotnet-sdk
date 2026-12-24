using CasCoreLib;
using CasDotnetSdk.Asymmetric;
using CasDotnetSdk.Asymmetric.Types;
using CasDotnetSdk.Helpers;
using System;
using System.Security.Cryptography;

namespace CasDotnetSdk.Signatures
{
    /// <summary>
    /// ECDSA signatures over P-256, P-384, P-521 and secp256k1. The message is hashed inside the
    /// library with the curve's hash (see <see cref="EllipticCurve"/>), so pass the message itself.
    /// Signing is deterministic (RFC 6979).
    /// <para>
    /// <see cref="Sign"/> / <see cref="Verify"/> use the fixed-size IEEE P1363 encoding
    /// (<c>r || s</c>), as JOSE, WebCrypto and .NET's <c>ECDsa.SignData</c> do. <see cref="SignDer"/> /
    /// <see cref="VerifyDer"/> use ASN.1 DER, as X.509, TLS and OpenSSL do.
    /// </para>
    /// <para>
    /// ECDSA is not post-quantum: prefer <c>MLDSAWrapper</c> for new designs. Don't use one key pair
    /// for both ECDSA and ECDH.
    /// </para>
    /// </summary>
    public unsafe class ECDSAWrapper
    {
        private delegate EcdsaSignatureResult SignFn(uint curve, byte* privateKey, byte* message, nuint messageLength);
        private delegate CasVerifyResult VerifyFn(uint curve, byte* publicKey, byte* message, nuint messageLength, byte* signature, nuint signatureLength);

        public ECDSAWrapper()
        {
        }

        /// <summary>
        /// Generates an ECDSA key pair.
        /// </summary>
        /// <param name="curve">The curve of the key pair.</param>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="curve"/> is not a defined value.</exception>
        public EllipticCurveKeyPair GenerateKeyPair(EllipticCurve curve)
        {
            return EllipticCurveNative.Generate(curve, NativeMethods.ecdsa_generate_key_pair, "ECDSA key generation");
        }

        /// <summary>
        /// Signs a message, returning a fixed-size IEEE P1363 signature (<c>r || s</c>): 64 bytes for P-256 and secp256k1, 96 for P-384, 132 for P-521.
        /// </summary>
        /// <param name="curve">The curve of the key.</param>
        /// <param name="privateKey">The PEM private key (PKCS#8, or SEC1 <c>EC PRIVATE KEY</c>).</param>
        /// <param name="dataToSign">The message to sign. May be empty.</param>
        /// <exception cref="CasException"><see cref="CasErrorCode.InvalidPemKey"/> when the key can't be parsed or is for another curve.</exception>
        public byte[] Sign(EllipticCurve curve, string privateKey, byte[] dataToSign)
        {
            return SignCore(curve, privateKey, dataToSign, NativeMethods.ecdsa_sign);
        }

        /// <summary>
        /// Verifies an IEEE P1363 signature.
        /// <para>
        /// For secp256k1 this accepts both the low-S and the high-S form of a signature, so a third
        /// party can turn one valid signature into another. Where that matters, as in Bitcoin and
        /// Ethereum, use <see cref="VerifySecp256k1LowS"/>.
        /// </para>
        /// </summary>
        /// <param name="curve">The curve of the key.</param>
        /// <param name="publicKey">The SPKI PEM public key.</param>
        /// <param name="dataToVerify">The message the signature is expected to cover.</param>
        /// <param name="signature">The signature to verify.</param>
        /// <returns><c>false</c> when the signature is wrong or malformed.</returns>
        /// <exception cref="CasException"><see cref="CasErrorCode.InvalidPemKey"/> when the key can't be parsed or is for another curve.</exception>
        public bool Verify(EllipticCurve curve, string publicKey, byte[] dataToVerify, byte[] signature)
        {
            return VerifyCore(curve, publicKey, dataToVerify, signature, NativeMethods.ecdsa_verify);
        }

        /// <summary>
        /// Verifies a secp256k1 IEEE P1363 signature and rejects the high-S form, as Bitcoin (BIP-62 /
        /// BIP-146) and Ethereum require. Signatures from <see cref="Sign"/> are always low-S.
        /// </summary>
        /// <param name="publicKey">The SPKI PEM public key, on secp256k1.</param>
        /// <param name="dataToVerify">The message the signature is expected to cover.</param>
        /// <param name="signature">The signature to verify.</param>
        /// <returns><c>false</c> when the signature is wrong, malformed or high-S.</returns>
        /// <exception cref="CasException"><see cref="CasErrorCode.InvalidPemKey"/> when the key can't be parsed or is for another curve.</exception>
        public bool VerifySecp256k1LowS(string publicKey, byte[] dataToVerify, byte[] signature)
        {
            return VerifyCore(EllipticCurve.Secp256k1, publicKey, dataToVerify, signature, (_, key, message, messageLength, sig, sigLength) =>
                NativeMethods.ecdsa_secp256k1_verify_low_s(key, message, messageLength, sig, sigLength));
        }

        /// <summary>
        /// Signs a message, returning an ASN.1 DER signature.
        /// </summary>
        /// <param name="curve">The curve of the key.</param>
        /// <param name="privateKey">The PEM private key (PKCS#8, or SEC1 <c>EC PRIVATE KEY</c>).</param>
        /// <param name="dataToSign">The message to sign. May be empty.</param>
        /// <exception cref="CasException"><see cref="CasErrorCode.InvalidPemKey"/> when the key can't be parsed or is for another curve.</exception>
        public byte[] SignDer(EllipticCurve curve, string privateKey, byte[] dataToSign)
        {
            return SignCore(curve, privateKey, dataToSign, NativeMethods.ecdsa_sign_der);
        }

        /// <summary>
        /// Verifies an ASN.1 DER signature.
        /// <para>
        /// For secp256k1 this accepts both the low-S and the high-S form of a signature, so a third
        /// party can turn one valid signature into another. Where that matters, as in Bitcoin and
        /// Ethereum, use <see cref="VerifySecp256k1LowSDer"/>.
        /// </para>
        /// </summary>
        /// <param name="curve">The curve of the key.</param>
        /// <param name="publicKey">The SPKI PEM public key.</param>
        /// <param name="dataToVerify">The message the signature is expected to cover.</param>
        /// <param name="signature">The signature to verify.</param>
        /// <returns><c>false</c> when the signature is wrong or malformed.</returns>
        /// <exception cref="CasException"><see cref="CasErrorCode.InvalidPemKey"/> when the key can't be parsed or is for another curve.</exception>
        public bool VerifyDer(EllipticCurve curve, string publicKey, byte[] dataToVerify, byte[] signature)
        {
            return VerifyCore(curve, publicKey, dataToVerify, signature, NativeMethods.ecdsa_verify_der);
        }

        /// <summary>
        /// Verifies a secp256k1 ASN.1 DER signature and rejects the high-S form, as Bitcoin (BIP-62 /
        /// BIP-146) and Ethereum require. Signatures from <see cref="SignDer"/> are always low-S.
        /// </summary>
        /// <param name="publicKey">The SPKI PEM public key, on secp256k1.</param>
        /// <param name="dataToVerify">The message the signature is expected to cover.</param>
        /// <param name="signature">The signature to verify.</param>
        /// <returns><c>false</c> when the signature is wrong, malformed or high-S.</returns>
        /// <exception cref="CasException"><see cref="CasErrorCode.InvalidPemKey"/> when the key can't be parsed or is for another curve.</exception>
        public bool VerifySecp256k1LowSDer(string publicKey, byte[] dataToVerify, byte[] signature)
        {
            return VerifyCore(EllipticCurve.Secp256k1, publicKey, dataToVerify, signature, (_, key, message, messageLength, sig, sigLength) =>
                NativeMethods.ecdsa_secp256k1_verify_der_low_s(key, message, messageLength, sig, sigLength));
        }

        private static byte[] SignCore(EllipticCurve curve, string privateKey, byte[] dataToSign, SignFn native)
        {
            EllipticCurveNative.CheckCurve(curve);
            ArgumentNullException.ThrowIfNull(privateKey);
            ArgumentNullException.ThrowIfNull(dataToSign);

            byte[] privateKeyBytes = NativeString.ToCString(privateKey);
            try
            {
                fixed (byte* privateKeyPtr = privateKeyBytes)
                fixed (byte* dataPtr = NativePin.Of(dataToSign))
                {
                    EcdsaSignatureResult result = native((uint)curve, privateKeyPtr, dataPtr, (nuint)dataToSign.Length);
                    CasErrorHandler.ThrowIfError(result.error_code, "ECDSA sign");
                    return NativeByteBuffer.CopyAndFree(result.signature_ptr, result.signature_length);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(privateKeyBytes);
            }
        }

        private static bool VerifyCore(EllipticCurve curve, string publicKey, byte[] dataToVerify, byte[] signature, VerifyFn native)
        {
            EllipticCurveNative.CheckCurve(curve);
            ArgumentNullException.ThrowIfNull(publicKey);
            ArgumentNullException.ThrowIfNull(dataToVerify);
            ArgumentNullException.ThrowIfNull(signature);

            fixed (byte* publicKeyPtr = NativeString.ToCString(publicKey))
            fixed (byte* dataPtr = NativePin.Of(dataToVerify))
            fixed (byte* signaturePtr = NativePin.Of(signature))
            {
                CasVerifyResult result = native((uint)curve, publicKeyPtr, dataPtr, (nuint)dataToVerify.Length, signaturePtr, (nuint)signature.Length);
                CasErrorHandler.ThrowIfError(result.error_code, "ECDSA verify");
                return result.is_valid;
            }
        }
    }
}
