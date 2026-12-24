using CasCoreLib;
using CasDotnetSdk.Helpers;
using CasDotnetSdk.PQC.Types;
using System;

namespace CasDotnetSdk.PQC
{
    /// <summary>
    /// ML-DSA (FIPS 204) post-quantum digital signatures, ML-DSA-65 unless another
    /// <see cref="MLDSAParameterSet"/> is chosen. Signing is deterministic.
    /// <para>
    /// Deterministic signing is a valid FIPS 204 mode and needs no randomness at signing time.
    /// FIPS 204 prefers the hedged (randomized) variant where an attacker can measure power or
    /// electromagnetic side channels or inject faults while signing; this wrapper does not
    /// expose it.
    /// </para>
    /// </summary>
    public unsafe class MLDSAWrapper
    {
        /// <summary>The longest context string accepted, in bytes.</summary>
        public const int MaxContextLength = 255;

        private delegate MlDsaKeyPairResult GenerateFn();
        private delegate MlDsaSignature SignFn(byte* signingKey, nuint signingKeyLength, byte* message, nuint messageLength, byte* context, nuint contextLength);
        private delegate CasVerifyResult VerifyFn(byte* verificationKey, nuint verificationKeyLength, byte* signature, nuint signatureLength, byte* message, nuint messageLength, byte* context, nuint contextLength);

        private readonly GenerateFn _generate;
        private readonly SignFn _sign;
        private readonly VerifyFn _verify;

        /// <summary>
        /// Uses ML-DSA-65.
        /// </summary>
        public MLDSAWrapper() : this(MLDSAParameterSet.MLDSA65)
        {
        }

        /// <summary>
        /// Uses the given parameter set for every call on this instance.
        /// </summary>
        /// <param name="parameterSet">The parameter set. Signer and verifier must use the same one.</param>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="parameterSet"/> is not a defined value.</exception>
        public MLDSAWrapper(MLDSAParameterSet parameterSet)
        {
            ParameterSet = parameterSet;
            switch (parameterSet)
            {
                case MLDSAParameterSet.MLDSA44:
                    _generate = NativeMethods.ml_dsa_44_generate_signing_and_verification_key;
                    _sign = NativeMethods.ml_dsa_44_sign_message_with_context;
                    _verify = NativeMethods.ml_dsa_44_verify_signature_with_context;
                    break;
                case MLDSAParameterSet.MLDSA65:
                    _generate = NativeMethods.ml_dsa_65_generate_signing_and_verification_key;
                    _sign = NativeMethods.ml_dsa_65_sign_message_with_context;
                    _verify = NativeMethods.ml_dsa_65_verify_signature_with_context;
                    break;
                case MLDSAParameterSet.MLDSA87:
                    _generate = NativeMethods.ml_dsa_87_generate_signing_and_verification_key;
                    _sign = NativeMethods.ml_dsa_87_sign_message_with_context;
                    _verify = NativeMethods.ml_dsa_87_verify_signature_with_context;
                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(parameterSet), parameterSet, "Unknown ML-DSA parameter set.");
            }
        }

        /// <summary>The parameter set this instance uses.</summary>
        public MLDSAParameterSet ParameterSet { get; }

        /// <summary>
        /// Generates a signing and verification key pair. See <see cref="MLDSAParameterSet"/> for the key lengths.
        /// </summary>
        public MLDSAKeyPair GenerateSigningAndVerificationKey()
        {
            MlDsaKeyPairResult result = _generate();
            try
            {
                CasErrorHandler.ThrowIfError(result.error_code, "ML-DSA key generation");
                return new MLDSAKeyPair
                {
                    SigningKey = NativeByteBuffer.Copy(result.signing_key_ptr, result.signing_key_length),
                    VerificationKey = NativeByteBuffer.Copy(result.verification_key_ptr, result.verification_key_length)
                };
            }
            finally
            {
                NativeMethods.free_ml_dsa_key_pair_result(&result);
            }
        }

        /// <summary>
        /// Signs <paramref name="message"/> with an empty context, returning the signature.
        /// </summary>
        /// <param name="signingKey">The signing key, for this instance's parameter set.</param>
        /// <param name="message">The message bytes to sign.</param>
        public byte[] Sign(byte[] signingKey, byte[] message)
        {
            return Sign(signingKey, message, Array.Empty<byte>());
        }

        /// <summary>
        /// Signs <paramref name="message"/> bound to a <paramref name="context"/>, returning the signature.
        /// </summary>
        /// <param name="signingKey">The signing key, for this instance's parameter set.</param>
        /// <param name="message">The message bytes to sign.</param>
        /// <param name="context">A context string of at most 255 bytes that separates the uses of one key. The verifier must pass the same one. Empty is the same as no context.</param>
        /// <exception cref="ArgumentException"><paramref name="context"/> is over 255 bytes.</exception>
        public byte[] Sign(byte[] signingKey, byte[] message, byte[] context)
        {
            ArgumentNullException.ThrowIfNull(signingKey);
            ArgumentNullException.ThrowIfNull(message);
            CheckContext(context);

            fixed (byte* signingKeyPtr = NativePin.Of(signingKey))
            fixed (byte* messagePtr = NativePin.Of(message))
            fixed (byte* contextPtr = NativePin.Of(context))
            {
                MlDsaSignature result = _sign(signingKeyPtr, (nuint)signingKey.Length, messagePtr, (nuint)message.Length, contextPtr, (nuint)context.Length);
                CasErrorHandler.ThrowIfError(result.error_code, "ML-DSA sign");
                return NativeByteBuffer.CopyAndFree(result.signature_ptr, result.signature_length);
            }
        }

        /// <summary>
        /// Verifies a <paramref name="signature"/> over <paramref name="message"/> made with an empty context.
        /// </summary>
        /// <param name="verificationKey">The verification key, for this instance's parameter set.</param>
        /// <param name="signature">The signature to verify.</param>
        /// <param name="message">The message the signature is expected to cover.</param>
        public bool Verify(byte[] verificationKey, byte[] signature, byte[] message)
        {
            return Verify(verificationKey, signature, message, Array.Empty<byte>());
        }

        /// <summary>
        /// Verifies a <paramref name="signature"/> over <paramref name="message"/> made with a <paramref name="context"/>.
        /// </summary>
        /// <param name="verificationKey">The verification key, for this instance's parameter set.</param>
        /// <param name="signature">The signature to verify.</param>
        /// <param name="message">The message the signature is expected to cover.</param>
        /// <param name="context">The context string the message was signed with, at most 255 bytes.</param>
        /// <exception cref="ArgumentException"><paramref name="context"/> is over 255 bytes.</exception>
        public bool Verify(byte[] verificationKey, byte[] signature, byte[] message, byte[] context)
        {
            ArgumentNullException.ThrowIfNull(verificationKey);
            ArgumentNullException.ThrowIfNull(signature);
            ArgumentNullException.ThrowIfNull(message);
            CheckContext(context);

            fixed (byte* verificationKeyPtr = NativePin.Of(verificationKey))
            fixed (byte* signaturePtr = NativePin.Of(signature))
            fixed (byte* messagePtr = NativePin.Of(message))
            fixed (byte* contextPtr = NativePin.Of(context))
            {
                CasVerifyResult result = _verify(verificationKeyPtr, (nuint)verificationKey.Length, signaturePtr, (nuint)signature.Length, messagePtr, (nuint)message.Length, contextPtr, (nuint)context.Length);
                CasErrorHandler.ThrowIfError(result.error_code, "ML-DSA verify");
                return result.is_valid;
            }
        }

        private static void CheckContext(byte[] context)
        {
            ArgumentNullException.ThrowIfNull(context);
            if (context.Length > MaxContextLength)
            {
                throw new ArgumentException($"The context must be at most {MaxContextLength} bytes.", nameof(context));
            }
        }
    }
}
