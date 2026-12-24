using CasCoreLib;
using CasDotnetSdk.PQC.Types;

namespace CasDotnetSdk.PQC
{
    /// <summary>
    /// X-Wing (draft-connolly-cfrg-xwing-kem-06), a hybrid key encapsulation mechanism that combines
    /// X25519 and ML-KEM-768. The shared secret stays safe if either of them is broken. It is used
    /// like <see cref="MLKEMWrapper"/>.
    /// <para>
    /// X-Wing is still an IETF draft, so a later version could change the format.
    /// </para>
    /// </summary>
    public unsafe class XWingWrapper
    {
        public XWingWrapper()
        {
        }

        /// <summary>
        /// Generates an X-Wing key pair: a 32-byte secret key and a 1216-byte public key.
        /// </summary>
        public MLKemKeyPair GenerateKeyPair()
        {
            return KemNative.GenerateKeyPair(NativeMethods.x_wing_generate_key_pair, "X-Wing");
        }

        /// <summary>
        /// Encapsulates to an X-Wing public key, returning the 1120-byte ciphertext to send to the
        /// secret-key holder and the 32-byte shared secret the sender derives locally.
        /// </summary>
        /// <param name="publicKey">The 1216-byte public key.</param>
        public MLKemEncapsulateResult Encapsulate(byte[] publicKey)
        {
            return KemNative.Encapsulate(publicKey, NativeMethods.x_wing_encapsulate_shared_secret, "X-Wing");
        }

        /// <summary>
        /// Decapsulates an X-Wing ciphertext with the secret key, returning the 32-byte shared secret.
        /// A changed ciphertext gives a different secret, not an error (implicit rejection).
        /// </summary>
        /// <param name="secretKey">The 32-byte secret key.</param>
        /// <param name="ciphertext">The 1120-byte ciphertext produced by <see cref="Encapsulate"/>.</param>
        public byte[] Decapsulate(byte[] secretKey, byte[] ciphertext)
        {
            return KemNative.Decapsulate(secretKey, ciphertext, NativeMethods.x_wing_decapsulate_shared_secret, "X-Wing");
        }
    }
}
