using CasCoreLib;
using CasDotnetSdk.Asymmetric;
using CasDotnetSdk.Asymmetric.Types;
using CasDotnetSdk.Helpers;
using System;
using System.Security.Cryptography;

namespace CasDotnetSdk.KeyExchange
{
    /// <summary>
    /// Elliptic-curve Diffie-Hellman over P-256, P-384, P-521 and secp256k1.
    /// <para>
    /// ECDH is not post-quantum: prefer <c>XWingWrapper</c> or <c>MLKEMWrapper</c> for new designs.
    /// Don't use one key pair for both ECDSA and ECDH.
    /// </para>
    /// </summary>
    public unsafe class ECDHWrapper
    {
        public ECDHWrapper()
        {
        }

        /// <summary>
        /// Generates an ECDH key pair.
        /// </summary>
        /// <param name="curve">The curve of the key pair. Both parties must use the same one.</param>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="curve"/> is not a defined value.</exception>
        public EllipticCurveKeyPair GenerateKeyPair(EllipticCurve curve)
        {
            return EllipticCurveNative.Generate(curve, NativeMethods.ecdh_generate_key_pair, "ECDH key generation");
        }

        /// <summary>
        /// Computes the shared secret between your private key and the other party's public key:
        /// 32 bytes for P-256 and secp256k1, 48 for P-384, 66 for P-521.
        /// <para>
        /// It is not uniformly random, so don't use it as a key: derive one with <c>HkdfWrapper</c>.
        /// Clear it with <c>CryptographicOperations.ZeroMemory</c> when you are done.
        /// </para>
        /// </summary>
        /// <param name="curve">The curve of both keys.</param>
        /// <param name="privateKey">Your PEM private key (PKCS#8, or SEC1 <c>EC PRIVATE KEY</c>).</param>
        /// <param name="otherUserPublicKey">The other party's SPKI PEM public key. It is checked to be a valid point on the curve.</param>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="curve"/> is not a defined value.</exception>
        /// <exception cref="CasException"><see cref="CasErrorCode.InvalidPemKey"/> when a key can't be parsed, is for another curve or is not a valid point.</exception>
        public byte[] GenerateSharedSecret(EllipticCurve curve, string privateKey, string otherUserPublicKey)
        {
            EllipticCurveNative.CheckCurve(curve);
            ArgumentNullException.ThrowIfNull(privateKey);
            ArgumentNullException.ThrowIfNull(otherUserPublicKey);

            byte[] privateKeyBytes = NativeString.ToCString(privateKey);
            try
            {
                fixed (byte* privateKeyPtr = privateKeyBytes)
                fixed (byte* publicKeyPtr = NativeString.ToCString(otherUserPublicKey))
                {
                    EcdhSharedSecretResult result = NativeMethods.ecdh_diffie_hellman((uint)curve, privateKeyPtr, publicKeyPtr);
                    CasErrorHandler.ThrowIfError(result.error_code, "ECDH shared secret");
                    return NativeByteBuffer.CopyAndFree(result.shared_secret_ptr, result.shared_secret_length);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(privateKeyBytes);
            }
        }
    }
}
