using CasCoreLib;
using CasDotnetSdk.Helpers;
using CasDotnetSdk.PQC.Types;
using System;

namespace CasDotnetSdk.PQC
{
    /// <summary>
    /// SLH-DSA (FIPS 205) post-quantum hash-based digital signatures, SLH-DSA-SHAKE-128f unless
    /// another <see cref="SLHDSAParameterSet"/> is chosen. Signing is deterministic. Signatures are
    /// large, but rely only on the security of the hash function.
    /// </summary>
    public unsafe class SLHDSAWrapper
    {
        /// <summary>The longest context string accepted, in bytes.</summary>
        public const int MaxContextLength = 255;

        /// <summary>
        /// Uses SLH-DSA-SHAKE-128f.
        /// </summary>
        public SLHDSAWrapper() : this(SLHDSAParameterSet.Shake_128f)
        {
        }

        /// <summary>
        /// Uses the given parameter set for every call on this instance.
        /// </summary>
        /// <param name="parameterSet">The parameter set. Signer and verifier must use the same one.</param>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="parameterSet"/> is not a defined value.</exception>
        public SLHDSAWrapper(SLHDSAParameterSet parameterSet)
        {
            if (!Enum.IsDefined(parameterSet))
            {
                throw new ArgumentOutOfRangeException(nameof(parameterSet), parameterSet, "Unknown SLH-DSA parameter set.");
            }
            ParameterSet = parameterSet;
        }

        /// <summary>The parameter set this instance uses.</summary>
        public SLHDSAParameterSet ParameterSet { get; }

        /// <summary>
        /// Generates a signing and verification key pair. See <see cref="SLHDSAParameterSet"/> for the key lengths.
        /// </summary>
        public SLHDSAKeyPair GenerateSigningAndVerificationKey()
        {
            SlhDsaKeyPairResult result = NativeMethods.slh_dsa_parameter_set_generate_signing_and_verification_key((uint)ParameterSet);
            try
            {
                CasErrorHandler.ThrowIfError(result.error_code, "SLH-DSA key generation");
                return new SLHDSAKeyPair
                {
                    SigningKey = NativeByteBuffer.Copy(result.signing_key_ptr, result.signing_key_length),
                    VerificationKey = NativeByteBuffer.Copy(result.verification_key_ptr, result.verification_key_length)
                };
            }
            finally
            {
                NativeMethods.free_slh_dsa_key_pair_result(&result);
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
                SlhDsaSignature result = NativeMethods.slh_dsa_parameter_set_sign_message_with_context((uint)ParameterSet, signingKeyPtr, (nuint)signingKey.Length, messagePtr, (nuint)message.Length, contextPtr, (nuint)context.Length);
                CasErrorHandler.ThrowIfError(result.error_code, "SLH-DSA sign");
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
                CasVerifyResult result = NativeMethods.slh_dsa_parameter_set_verify_signature_with_context((uint)ParameterSet, verificationKeyPtr, (nuint)verificationKey.Length, signaturePtr, (nuint)signature.Length, messagePtr, (nuint)message.Length, contextPtr, (nuint)context.Length);
                CasErrorHandler.ThrowIfError(result.error_code, "SLH-DSA verify");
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
