using CasCoreLib;
using CasDotnetSdk.Helpers;
using System;

namespace CasDotnetSdk.Hashers
{
    /// <summary>
    /// AES-CMAC (NIST SP 800-38B, RFC 4493): a 16-byte authentication tag under an AES key.
    /// Generate a key with <c>AESWrapper.Aes128Key</c> or <c>AESWrapper.Aes256Key</c>.
    /// </summary>
    public unsafe class CmacWrapper
    {
        private delegate CmacSignResult SignFn(byte* key, nuint keyLength, byte* message, nuint messageLength);
        private delegate CasVerifyResult VerifyFn(byte* key, nuint keyLength, byte* message, nuint messageLength, byte* tag, nuint tagLength);

        public CmacWrapper()
        {
        }

        /// <summary>
        /// Computes the 16-byte AES-128-CMAC tag of a message.
        /// </summary>
        /// <param name="key">The 16-byte AES key.</param>
        /// <param name="message">The message to authenticate. May be empty.</param>
        /// <exception cref="CasException"><see cref="CasErrorCode.InvalidKey"/> when the key is not 16 bytes.</exception>
        public byte[] Aes128CmacSign(byte[] key, byte[] message)
        {
            return Sign(key, message, NativeMethods.aes_128_cmac_sign);
        }

        /// <summary>
        /// Verifies an AES-128-CMAC tag in constant time.
        /// </summary>
        /// <param name="key">The 16-byte AES key the tag was made with.</param>
        /// <param name="message">The message the tag is expected to cover. May be empty.</param>
        /// <param name="tag">The 16-byte tag to check.</param>
        /// <exception cref="CasException"><see cref="CasErrorCode.InvalidKey"/> when the key is not 16 bytes.</exception>
        public bool Aes128CmacVerify(byte[] key, byte[] message, byte[] tag)
        {
            return Verify(key, message, tag, NativeMethods.aes_128_cmac_verify);
        }

        /// <summary>
        /// Computes the 16-byte AES-256-CMAC tag of a message.
        /// </summary>
        /// <param name="key">The 32-byte AES key.</param>
        /// <param name="message">The message to authenticate. May be empty.</param>
        /// <exception cref="CasException"><see cref="CasErrorCode.InvalidKey"/> when the key is not 32 bytes.</exception>
        public byte[] Aes256CmacSign(byte[] key, byte[] message)
        {
            return Sign(key, message, NativeMethods.aes_256_cmac_sign);
        }

        /// <summary>
        /// Verifies an AES-256-CMAC tag in constant time.
        /// </summary>
        /// <param name="key">The 32-byte AES key the tag was made with.</param>
        /// <param name="message">The message the tag is expected to cover. May be empty.</param>
        /// <param name="tag">The 16-byte tag to check.</param>
        /// <exception cref="CasException"><see cref="CasErrorCode.InvalidKey"/> when the key is not 32 bytes.</exception>
        public bool Aes256CmacVerify(byte[] key, byte[] message, byte[] tag)
        {
            return Verify(key, message, tag, NativeMethods.aes_256_cmac_verify);
        }

        private static byte[] Sign(byte[] key, byte[] message, SignFn native)
        {
            ArgumentNullException.ThrowIfNull(key);
            ArgumentNullException.ThrowIfNull(message);

            fixed (byte* keyPtr = NativePin.Of(key))
            fixed (byte* messagePtr = NativePin.Of(message))
            {
                CmacSignResult result = native(keyPtr, (nuint)key.Length, messagePtr, (nuint)message.Length);
                CasErrorHandler.ThrowIfError(result.error_code, "AES-CMAC sign");
                return NativeByteBuffer.CopyAndFree(result.tag_ptr, result.length);
            }
        }

        private static bool Verify(byte[] key, byte[] message, byte[] tag, VerifyFn native)
        {
            ArgumentNullException.ThrowIfNull(key);
            ArgumentNullException.ThrowIfNull(message);
            ArgumentNullException.ThrowIfNull(tag);

            fixed (byte* keyPtr = NativePin.Of(key))
            fixed (byte* messagePtr = NativePin.Of(message))
            fixed (byte* tagPtr = NativePin.Of(tag))
            {
                CasVerifyResult result = native(keyPtr, (nuint)key.Length, messagePtr, (nuint)message.Length, tagPtr, (nuint)tag.Length);
                CasErrorHandler.ThrowIfError(result.error_code, "AES-CMAC verify");
                return result.is_valid;
            }
        }
    }
}
