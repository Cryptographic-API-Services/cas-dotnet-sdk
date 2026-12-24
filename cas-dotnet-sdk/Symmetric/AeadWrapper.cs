using CasCoreLib;
using CasDotnetSdk.Helpers;
using CasDotnetSdk.Symmetric.Types;
using System;

namespace CasDotnetSdk.Symmetric
{
    /// <summary>
    /// More authenticated encryption modes, picked with an <see cref="AeadMode"/>: XChaCha20-Poly1305,
    /// XAES-256-GCM, AES-SIV, AES-CCM, AES-EAX and AES-OCB3.
    /// <para>
    /// <see cref="Seal"/> draws a fresh random nonce for every message, so the caller never handles
    /// one. For AES-CCM and AES-OCB3, whose nonce is 12 bytes, that is safe for about 2^32 messages
    /// per key: rotate the key before then.
    /// </para>
    /// </summary>
    public unsafe class AeadWrapper
    {
        public AeadWrapper()
        {
        }

        /// <summary>
        /// Generates a random key of the right length for <paramref name="mode"/>.
        /// </summary>
        /// <param name="mode">The mode the key is for.</param>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="mode"/> is not a defined value.</exception>
        public byte[] GenerateKey(AeadMode mode)
        {
            CheckMode(mode);
            return Read(NativeMethods.aead_generate_key((uint)mode), "AEAD key generation");
        }

        /// <summary>
        /// Encrypts and authenticates <paramref name="plaintext"/> under a fresh random nonce.
        /// Returns <c>nonce || ciphertext || tag</c> (AES-SIV: <c>nonce || tag || ciphertext</c>),
        /// which <see cref="Open"/> takes back.
        /// </summary>
        /// <param name="mode">The mode to encrypt with.</param>
        /// <param name="key">A key from <see cref="GenerateKey"/> for the same mode.</param>
        /// <param name="plaintext">The data to encrypt. May be empty.</param>
        /// <param name="aad">Associated data to authenticate but not encrypt. <c>null</c> means empty. It is not part of the output.</param>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="mode"/> is not a defined value.</exception>
        /// <exception cref="CasException"><see cref="CasErrorCode.InvalidKey"/> for a key of the wrong length; <see cref="CasErrorCode.EncryptionFailed"/> for an AES-CCM message over 16 MiB.</exception>
        public byte[] Seal(AeadMode mode, byte[] key, byte[] plaintext, byte[]? aad = null)
        {
            CheckMode(mode);
            ArgumentNullException.ThrowIfNull(key);
            ArgumentNullException.ThrowIfNull(plaintext);
            aad ??= Array.Empty<byte>();

            fixed (byte* keyPtr = NativePin.Of(key))
            fixed (byte* plaintextPtr = NativePin.Of(plaintext))
            fixed (byte* aadPtr = NativePin.Of(aad))
            {
                return Read(NativeMethods.aead_seal((uint)mode, keyPtr, (nuint)key.Length, plaintextPtr, (nuint)plaintext.Length, aadPtr, (nuint)aad.Length), "AEAD seal");
            }
        }

        /// <summary>
        /// Decrypts a message from <see cref="Seal"/>.
        /// </summary>
        /// <param name="mode">The mode it was sealed with.</param>
        /// <param name="key">The key it was sealed with.</param>
        /// <param name="sealedMessage">The output of <see cref="Seal"/>.</param>
        /// <param name="aad">The associated data it was sealed with. <c>null</c> means empty.</param>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="mode"/> is not a defined value.</exception>
        /// <exception cref="CasException"><see cref="CasErrorCode.DecryptionFailed"/> when the message, key or associated data is wrong; <see cref="CasErrorCode.InvalidInput"/> when the message is too short to hold a nonce and a tag; <see cref="CasErrorCode.InvalidKey"/> for a key of the wrong length.</exception>
        public byte[] Open(AeadMode mode, byte[] key, byte[] sealedMessage, byte[]? aad = null)
        {
            CheckMode(mode);
            ArgumentNullException.ThrowIfNull(key);
            ArgumentNullException.ThrowIfNull(sealedMessage);
            aad ??= Array.Empty<byte>();

            fixed (byte* keyPtr = NativePin.Of(key))
            fixed (byte* sealedPtr = NativePin.Of(sealedMessage))
            fixed (byte* aadPtr = NativePin.Of(aad))
            {
                return Read(NativeMethods.aead_open((uint)mode, keyPtr, (nuint)key.Length, sealedPtr, (nuint)sealedMessage.Length, aadPtr, (nuint)aad.Length), "AEAD open");
            }
        }

        private static void CheckMode(AeadMode mode)
        {
            if (!Enum.IsDefined(mode))
            {
                throw new ArgumentOutOfRangeException(nameof(mode), mode, "Unknown AEAD mode.");
            }
        }

        private static byte[] Read(AeadResult result, string operation)
        {
            CasErrorHandler.ThrowIfError(result.error_code, operation);
            return NativeByteBuffer.CopyAndFree(result.bytes_ptr, result.length);
        }
    }
}
