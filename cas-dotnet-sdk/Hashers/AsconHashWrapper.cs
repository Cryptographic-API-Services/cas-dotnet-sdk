using CasCoreLib;

namespace CasDotnetSdk.Hashers
{
    /// <summary>
    /// Ascon-Hash256 (NIST SP 800-232), a lightweight hash with a 32-byte digest.
    /// </summary>
    public unsafe class AsconHashWrapper
    {
        public AsconHashWrapper()
        {
        }

        /// <summary>
        /// Hashes data using the Ascon-Hash256 algorithm.
        /// </summary>
        /// <param name="dataToHash">The data to hash. <c>null</c> and an empty array are both hashed as the empty message.</param>
        public byte[] Hash256(byte[]? dataToHash)
        {
            return ShaNative.Hash(dataToHash, NativeMethods.ascon_hash256_bytes);
        }

        /// <summary>
        /// Verifies data using the Ascon-Hash256 algorithm.
        /// </summary>
        /// <param name="dataToVerify">The original data. <c>null</c> and an empty array are both treated as the empty message.</param>
        /// <param name="hashedData">The Ascon-Hash256 digest to check against.</param>
        public bool Verify256(byte[]? dataToVerify, byte[] hashedData)
        {
            return ShaNative.Verify(dataToVerify, hashedData, nameof(hashedData), NativeMethods.ascon_hash256_bytes_verify);
        }
    }
}
