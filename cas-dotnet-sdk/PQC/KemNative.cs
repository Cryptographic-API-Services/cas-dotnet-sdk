using CasCoreLib;
using CasDotnetSdk.Helpers;
using CasDotnetSdk.PQC.Types;
using System;

namespace CasDotnetSdk.PQC
{
    /// <summary>
    /// Shared marshalling for ML-KEM and X-Wing, whose FFI functions have the same shape.
    /// </summary>
    internal static unsafe class KemNative
    {
        internal delegate MlKemKeyPairResult GenerateFn();
        internal delegate MlKemEncapsulateResult EncapsulateFn(byte* publicKey, nuint publicKeyLength);
        internal delegate MlKemDecapsulateResult DecapsulateFn(byte* secretKey, nuint secretKeyLength, byte* ciphertext, nuint ciphertextLength);

        internal static MLKemKeyPair GenerateKeyPair(GenerateFn native, string algorithm)
        {
            MlKemKeyPairResult result = native();
            try
            {
                CasErrorHandler.ThrowIfError(result.error_code, algorithm + " key generation");
                return new MLKemKeyPair
                {
                    SecretKey = NativeByteBuffer.Copy(result.secret_key_ptr, result.secret_key_length),
                    PublicKey = NativeByteBuffer.Copy(result.public_key_ptr, result.public_key_length)
                };
            }
            finally
            {
                NativeMethods.free_ml_kem_key_pair_result(&result);
            }
        }

        internal static MLKemEncapsulateResult Encapsulate(byte[] publicKey, EncapsulateFn native, string algorithm)
        {
            ArgumentNullException.ThrowIfNull(publicKey);

            fixed (byte* publicKeyPtr = NativePin.Of(publicKey))
            {
                MlKemEncapsulateResult result = native(publicKeyPtr, (nuint)publicKey.Length);
                try
                {
                    CasErrorHandler.ThrowIfError(result.error_code, algorithm + " encapsulate");
                    return new MLKemEncapsulateResult
                    {
                        Ciphertext = NativeByteBuffer.Copy(result.ciphertext_ptr, result.ciphertext_length),
                        SharedSecret = NativeByteBuffer.Copy(result.shared_secret_ptr, result.shared_secret_length)
                    };
                }
                finally
                {
                    NativeMethods.free_ml_kem_encapsulate_result(&result);
                }
            }
        }

        internal static byte[] Decapsulate(byte[] secretKey, byte[] ciphertext, DecapsulateFn native, string algorithm)
        {
            ArgumentNullException.ThrowIfNull(secretKey);
            ArgumentNullException.ThrowIfNull(ciphertext);

            fixed (byte* secretKeyPtr = NativePin.Of(secretKey))
            fixed (byte* ciphertextPtr = NativePin.Of(ciphertext))
            {
                MlKemDecapsulateResult result = native(secretKeyPtr, (nuint)secretKey.Length, ciphertextPtr, (nuint)ciphertext.Length);
                CasErrorHandler.ThrowIfError(result.error_code, algorithm + " decapsulate");
                return NativeByteBuffer.CopyAndFree(result.shared_secret_ptr, result.shared_secret_length);
            }
        }
    }
}
