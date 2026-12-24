using CasCoreLib;

namespace CasDotnetSdk.Hashers
{
    public unsafe class SHA2Wrapper : IHasherBase
    {
        /// <summary>
        /// A wrapper class for the SHA-2 hashing algorithms (FIPS 180-4).
        /// For SHA-3, use <see cref="SHAWrapper"/>.
        /// </summary>
        public SHA2Wrapper()
        {
        }

        /// <summary>
        /// Hashes data using the SHA-512 algorithm.
        /// </summary>
        /// <param name="dataToHash">The data to hash. <c>null</c> and an empty array are both hashed as the empty message.</param>
        public byte[] Hash512(byte[]? dataToHash)
        {
            return ShaNative.Hash(dataToHash, NativeMethods.sha2_512_bytes);
        }

        /// <summary>
        /// Hashes data using the SHA-256 algorithm.
        /// </summary>
        /// <param name="dataToHash">The data to hash. <c>null</c> and an empty array are both hashed as the empty message.</param>
        public byte[] Hash256(byte[]? dataToHash)
        {
            return ShaNative.Hash(dataToHash, NativeMethods.sha2_256_bytes);
        }

        /// <summary>
        /// Verifies data using the SHA-512 algorithm.
        /// </summary>
        /// <param name="dataToVerify">The original data. <c>null</c> and an empty array are both treated as the empty message.</param>
        /// <param name="hashedData">The SHA-512 digest to check against.</param>
        public bool Verify512(byte[]? dataToVerify, byte[] hashedData)
        {
            return ShaNative.Verify(dataToVerify, hashedData, nameof(hashedData), NativeMethods.sha2_512_bytes_verify);
        }

        /// <summary>
        /// Verifies data using the SHA-256 algorithm.
        /// </summary>
        /// <param name="dataToVerify">The original data. <c>null</c> and an empty array are both treated as the empty message.</param>
        /// <param name="hashedData">The SHA-256 digest to check against.</param>
        public bool Verify256(byte[]? dataToVerify, byte[] hashedData)
        {
            return ShaNative.Verify(dataToVerify, hashedData, nameof(hashedData), NativeMethods.sha2_256_bytes_verify);
        }

        /// <summary>
        /// Hashes data using the SHA-224 algorithm.
        /// </summary>
        /// <param name="dataToHash">The data to hash. <c>null</c> and an empty array are both hashed as the empty message.</param>
        public byte[] Hash224(byte[]? dataToHash)
        {
            return ShaNative.Hash(dataToHash, NativeMethods.sha2_224_bytes);
        }

        /// <summary>
        /// Verifies data using the SHA-224 algorithm.
        /// </summary>
        /// <param name="dataToVerify">The original data. <c>null</c> and an empty array are both treated as the empty message.</param>
        /// <param name="hashedData">The SHA-224 digest to check against.</param>
        public bool Verify224(byte[]? dataToVerify, byte[] hashedData)
        {
            return ShaNative.Verify(dataToVerify, hashedData, nameof(hashedData), NativeMethods.sha2_224_bytes_verify);
        }

        /// <summary>
        /// Hashes data using the SHA-384 algorithm.
        /// </summary>
        /// <param name="dataToHash">The data to hash. <c>null</c> and an empty array are both hashed as the empty message.</param>
        public byte[] Hash384(byte[]? dataToHash)
        {
            return ShaNative.Hash(dataToHash, NativeMethods.sha2_384_bytes);
        }

        /// <summary>
        /// Verifies data using the SHA-384 algorithm.
        /// </summary>
        /// <param name="dataToVerify">The original data. <c>null</c> and an empty array are both treated as the empty message.</param>
        /// <param name="hashedData">The SHA-384 digest to check against.</param>
        public bool Verify384(byte[]? dataToVerify, byte[] hashedData)
        {
            return ShaNative.Verify(dataToVerify, hashedData, nameof(hashedData), NativeMethods.sha2_384_bytes_verify);
        }

        /// <summary>
        /// Hashes data using the SHA-512/224 algorithm.
        /// </summary>
        /// <param name="dataToHash">The data to hash. <c>null</c> and an empty array are both hashed as the empty message.</param>
        public byte[] Hash512Truncated224(byte[]? dataToHash)
        {
            return ShaNative.Hash(dataToHash, NativeMethods.sha2_512_224_bytes);
        }

        /// <summary>
        /// Verifies data using the SHA-512/224 algorithm.
        /// </summary>
        /// <param name="dataToVerify">The original data. <c>null</c> and an empty array are both treated as the empty message.</param>
        /// <param name="hashedData">The SHA-512/224 digest to check against.</param>
        public bool Verify512Truncated224(byte[]? dataToVerify, byte[] hashedData)
        {
            return ShaNative.Verify(dataToVerify, hashedData, nameof(hashedData), NativeMethods.sha2_512_224_bytes_verify);
        }

        /// <summary>
        /// Hashes data using the SHA-512/256 algorithm.
        /// </summary>
        /// <param name="dataToHash">The data to hash. <c>null</c> and an empty array are both hashed as the empty message.</param>
        public byte[] Hash512Truncated256(byte[]? dataToHash)
        {
            return ShaNative.Hash(dataToHash, NativeMethods.sha2_512_256_bytes);
        }

        /// <summary>
        /// Verifies data using the SHA-512/256 algorithm.
        /// </summary>
        /// <param name="dataToVerify">The original data. <c>null</c> and an empty array are both treated as the empty message.</param>
        /// <param name="hashedData">The SHA-512/256 digest to check against.</param>
        public bool Verify512Truncated256(byte[]? dataToVerify, byte[] hashedData)
        {
            return ShaNative.Verify(dataToVerify, hashedData, nameof(hashedData), NativeMethods.sha2_512_256_bytes_verify);
        }
    }
}
