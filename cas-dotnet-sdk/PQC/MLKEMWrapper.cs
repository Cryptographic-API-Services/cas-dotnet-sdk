using CasCoreLib;
using CasDotnetSdk.PQC.Types;
using System;

namespace CasDotnetSdk.PQC
{
    /// <summary>
    /// ML-KEM (FIPS 203) post-quantum key encapsulation mechanism, ML-KEM-1024 unless another
    /// <see cref="MLKEMParameterSet"/> is chosen. The holder of the public key is sent a ciphertext;
    /// both parties derive the same 32-byte shared secret.
    /// </summary>
    public unsafe class MLKEMWrapper
    {
        private readonly KemNative.GenerateFn _generate;
        private readonly KemNative.EncapsulateFn _encapsulate;
        private readonly KemNative.DecapsulateFn _decapsulate;

        /// <summary>
        /// Uses ML-KEM-1024.
        /// </summary>
        public MLKEMWrapper() : this(MLKEMParameterSet.MLKEM1024)
        {
        }

        /// <summary>
        /// Uses the given parameter set for every call on this instance.
        /// </summary>
        /// <param name="parameterSet">The parameter set. Both parties must use the same one.</param>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="parameterSet"/> is not a defined value.</exception>
        public MLKEMWrapper(MLKEMParameterSet parameterSet)
        {
            ParameterSet = parameterSet;
            switch (parameterSet)
            {
                case MLKEMParameterSet.MLKEM512:
                    _generate = NativeMethods.ml_kem_512_generate_key_pair;
                    _encapsulate = NativeMethods.ml_kem_512_encapsulate_shared_secret;
                    _decapsulate = NativeMethods.ml_kem_512_decapsulate_shared_secret;
                    break;
                case MLKEMParameterSet.MLKEM768:
                    _generate = NativeMethods.ml_kem_768_generate_key_pair;
                    _encapsulate = NativeMethods.ml_kem_768_encapsulate_shared_secret;
                    _decapsulate = NativeMethods.ml_kem_768_decapsulate_shared_secret;
                    break;
                case MLKEMParameterSet.MLKEM1024:
                    _generate = NativeMethods.ml_kem_1024_generate_key_pair;
                    _encapsulate = NativeMethods.ml_kem_1024_encapsulate_shared_secret;
                    _decapsulate = NativeMethods.ml_kem_1024_decapsulate_shared_secret;
                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(parameterSet), parameterSet, "Unknown ML-KEM parameter set.");
            }
        }

        /// <summary>The parameter set this instance uses.</summary>
        public MLKEMParameterSet ParameterSet { get; }

        /// <summary>
        /// Generates a secret (decapsulation) and public (encapsulation) key pair. See
        /// <see cref="MLKEMParameterSet"/> for the key lengths.
        /// </summary>
        public MLKemKeyPair GenerateKeyPair()
        {
            return KemNative.GenerateKeyPair(_generate, "ML-KEM");
        }

        /// <summary>
        /// Encapsulates to a public key, returning the ciphertext to send to the secret-key holder and
        /// the shared secret the sender derives locally.
        /// </summary>
        /// <param name="publicKey">The public (encapsulation) key, for this instance's parameter set.</param>
        public MLKemEncapsulateResult Encapsulate(byte[] publicKey)
        {
            return KemNative.Encapsulate(publicKey, _encapsulate, "ML-KEM");
        }

        /// <summary>
        /// Decapsulates a <paramref name="ciphertext"/> with the secret key, returning the 32-byte
        /// shared secret. A changed ciphertext gives a different secret, not an error (implicit rejection).
        /// </summary>
        /// <param name="secretKey">The secret (decapsulation) key, for this instance's parameter set.</param>
        /// <param name="ciphertext">The ciphertext produced by <see cref="Encapsulate"/>.</param>
        public byte[] Decapsulate(byte[] secretKey, byte[] ciphertext)
        {
            return KemNative.Decapsulate(secretKey, ciphertext, _decapsulate, "ML-KEM");
        }
    }
}
