using CasCoreLib;
using CasDotnetSdk.Helpers;
using System;

namespace CasDotnetSdk.Symmetric
{
    /// <summary>
    /// AES key wrapping: encrypts a key under a key-encryption key (KEK). <c>Wrap</c> / <c>Unwrap</c>
    /// are AES-KW (RFC 3394) and need key data that is a multiple of 8 bytes, at least 16.
    /// <c>WrapWithPadding</c> / <c>UnwrapWithPadding</c> are AES-KWP (RFC 5649) and take any length
    /// from 1 byte. The two formats are not interchangeable. Wrapping needs no nonce, and unwrapping
    /// fails if the KEK is wrong or the wrapped key was changed.
    /// </summary>
    public unsafe class AesKeyWrapWrapper
    {
        private delegate AesKeyWrapResult WrapFn(byte* kek, nuint kekLength, byte* key, nuint keyLength);

        public AesKeyWrapWrapper()
        {
        }

        /// <summary>
        /// Wraps a key with AES-128-KW.
        /// </summary>
        /// <param name="keyEncryptionKey">The 16-byte KEK, for example from <see cref="AESWrapper.Aes128Key"/>.</param>
        /// <param name="keyToWrap">The key to protect: a multiple of 8 bytes, at least 16.</param>
        /// <exception cref="CasException"><see cref="CasErrorCode.InvalidKey"/> when the KEK is not 16 bytes; <see cref="CasErrorCode.InvalidInput"/> when the key has a length this mode can't wrap.</exception>
        public byte[] Aes128Wrap(byte[] keyEncryptionKey, byte[] keyToWrap)
        {
            return Run(keyEncryptionKey, keyToWrap, nameof(keyToWrap), NativeMethods.aes_128_kw_wrap, "AES key wrap");
        }

        /// <summary>
        /// Unwraps a key wrapped by <see cref="Aes128Wrap"/>. The result is secret: clear it with
        /// <c>CryptographicOperations.ZeroMemory</c> when you are done.
        /// </summary>
        /// <param name="keyEncryptionKey">The 16-byte KEK the key was wrapped with.</param>
        /// <param name="wrappedKey">The wrapped key.</param>
        /// <exception cref="CasException"><see cref="CasErrorCode.DecryptionFailed"/> when the KEK is wrong or the wrapped key was changed; <see cref="CasErrorCode.InvalidKey"/> or <see cref="CasErrorCode.InvalidInput"/> for a wrong length.</exception>
        public byte[] Aes128Unwrap(byte[] keyEncryptionKey, byte[] wrappedKey)
        {
            return Run(keyEncryptionKey, wrappedKey, nameof(wrappedKey), NativeMethods.aes_128_kw_unwrap, "AES key unwrap");
        }

        /// <summary>
        /// Wraps a key with AES-128-KWP.
        /// </summary>
        /// <param name="keyEncryptionKey">The 16-byte KEK, for example from <see cref="AESWrapper.Aes128Key"/>.</param>
        /// <param name="keyToWrap">The key to protect: at least 1 byte.</param>
        /// <exception cref="CasException"><see cref="CasErrorCode.InvalidKey"/> when the KEK is not 16 bytes; <see cref="CasErrorCode.InvalidInput"/> when the key has a length this mode can't wrap.</exception>
        public byte[] Aes128WrapWithPadding(byte[] keyEncryptionKey, byte[] keyToWrap)
        {
            return Run(keyEncryptionKey, keyToWrap, nameof(keyToWrap), NativeMethods.aes_128_kwp_wrap, "AES key wrap");
        }

        /// <summary>
        /// Unwraps a key wrapped by <see cref="Aes128WrapWithPadding"/>. The result is secret: clear it with
        /// <c>CryptographicOperations.ZeroMemory</c> when you are done.
        /// </summary>
        /// <param name="keyEncryptionKey">The 16-byte KEK the key was wrapped with.</param>
        /// <param name="wrappedKey">The wrapped key.</param>
        /// <exception cref="CasException"><see cref="CasErrorCode.DecryptionFailed"/> when the KEK is wrong or the wrapped key was changed; <see cref="CasErrorCode.InvalidKey"/> or <see cref="CasErrorCode.InvalidInput"/> for a wrong length.</exception>
        public byte[] Aes128UnwrapWithPadding(byte[] keyEncryptionKey, byte[] wrappedKey)
        {
            return Run(keyEncryptionKey, wrappedKey, nameof(wrappedKey), NativeMethods.aes_128_kwp_unwrap, "AES key unwrap");
        }

        /// <summary>
        /// Wraps a key with AES-256-KW.
        /// </summary>
        /// <param name="keyEncryptionKey">The 32-byte KEK, for example from <see cref="AESWrapper.Aes256Key"/>.</param>
        /// <param name="keyToWrap">The key to protect: a multiple of 8 bytes, at least 16.</param>
        /// <exception cref="CasException"><see cref="CasErrorCode.InvalidKey"/> when the KEK is not 32 bytes; <see cref="CasErrorCode.InvalidInput"/> when the key has a length this mode can't wrap.</exception>
        public byte[] Aes256Wrap(byte[] keyEncryptionKey, byte[] keyToWrap)
        {
            return Run(keyEncryptionKey, keyToWrap, nameof(keyToWrap), NativeMethods.aes_256_kw_wrap, "AES key wrap");
        }

        /// <summary>
        /// Unwraps a key wrapped by <see cref="Aes256Wrap"/>. The result is secret: clear it with
        /// <c>CryptographicOperations.ZeroMemory</c> when you are done.
        /// </summary>
        /// <param name="keyEncryptionKey">The 32-byte KEK the key was wrapped with.</param>
        /// <param name="wrappedKey">The wrapped key.</param>
        /// <exception cref="CasException"><see cref="CasErrorCode.DecryptionFailed"/> when the KEK is wrong or the wrapped key was changed; <see cref="CasErrorCode.InvalidKey"/> or <see cref="CasErrorCode.InvalidInput"/> for a wrong length.</exception>
        public byte[] Aes256Unwrap(byte[] keyEncryptionKey, byte[] wrappedKey)
        {
            return Run(keyEncryptionKey, wrappedKey, nameof(wrappedKey), NativeMethods.aes_256_kw_unwrap, "AES key unwrap");
        }

        /// <summary>
        /// Wraps a key with AES-256-KWP.
        /// </summary>
        /// <param name="keyEncryptionKey">The 32-byte KEK, for example from <see cref="AESWrapper.Aes256Key"/>.</param>
        /// <param name="keyToWrap">The key to protect: at least 1 byte.</param>
        /// <exception cref="CasException"><see cref="CasErrorCode.InvalidKey"/> when the KEK is not 32 bytes; <see cref="CasErrorCode.InvalidInput"/> when the key has a length this mode can't wrap.</exception>
        public byte[] Aes256WrapWithPadding(byte[] keyEncryptionKey, byte[] keyToWrap)
        {
            return Run(keyEncryptionKey, keyToWrap, nameof(keyToWrap), NativeMethods.aes_256_kwp_wrap, "AES key wrap");
        }

        /// <summary>
        /// Unwraps a key wrapped by <see cref="Aes256WrapWithPadding"/>. The result is secret: clear it with
        /// <c>CryptographicOperations.ZeroMemory</c> when you are done.
        /// </summary>
        /// <param name="keyEncryptionKey">The 32-byte KEK the key was wrapped with.</param>
        /// <param name="wrappedKey">The wrapped key.</param>
        /// <exception cref="CasException"><see cref="CasErrorCode.DecryptionFailed"/> when the KEK is wrong or the wrapped key was changed; <see cref="CasErrorCode.InvalidKey"/> or <see cref="CasErrorCode.InvalidInput"/> for a wrong length.</exception>
        public byte[] Aes256UnwrapWithPadding(byte[] keyEncryptionKey, byte[] wrappedKey)
        {
            return Run(keyEncryptionKey, wrappedKey, nameof(wrappedKey), NativeMethods.aes_256_kwp_unwrap, "AES key unwrap");
        }

        private static byte[] Run(byte[] keyEncryptionKey, byte[] key, string keyName, WrapFn native, string operation)
        {
            ArgumentNullException.ThrowIfNull(keyEncryptionKey);
            ArgumentNullException.ThrowIfNull(key, keyName);

            fixed (byte* kekPtr = NativePin.Of(keyEncryptionKey))
            fixed (byte* keyPtr = NativePin.Of(key))
            {
                AesKeyWrapResult result = native(kekPtr, (nuint)keyEncryptionKey.Length, keyPtr, (nuint)key.Length);
                CasErrorHandler.ThrowIfError(result.error_code, operation);
                return NativeByteBuffer.CopyAndFree(result.key_ptr, result.length);
            }
        }
    }
}
