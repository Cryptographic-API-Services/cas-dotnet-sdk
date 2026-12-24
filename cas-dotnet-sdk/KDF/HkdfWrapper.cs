using CasCoreLib;
using CasDotnetSdk.Helpers;
using System;

namespace CasDotnetSdk.KDF
{
    /// <summary>
    /// HKDF (RFC 5869) with HMAC-SHA-256, HMAC-SHA-384 and HMAC-SHA-512.
    /// <para>
    /// HKDF turns a secret that is already random, such as a Diffie-Hellman or KEM shared secret,
    /// into one or more keys. It is not a password hash: use <c>Argon2Wrapper</c> for passwords.
    /// </para>
    /// <para>
    /// Everything returned is secret. Clear it with <c>CryptographicOperations.ZeroMemory</c> when
    /// you are done.
    /// </para>
    /// </summary>
    public unsafe class HkdfWrapper
    {
        public HkdfWrapper()
        {
        }

        /// <summary>
        /// HKDF-SHA-256 Extract: concentrates <paramref name="inputKeyMaterial"/> into a 32-byte
        /// pseudorandom key for <see cref="ExpandSha256"/>.
        /// </summary>
        /// <param name="inputKeyMaterial">The secret input, for example a shared secret.</param>
        /// <param name="salt">An optional, non-secret random value. <c>null</c> and empty both mean no salt.</param>
        public byte[] ExtractSha256(byte[] inputKeyMaterial, byte[]? salt = null)
        {
            return KdfNative.Extract(inputKeyMaterial, salt, NativeMethods.hkdf_sha256_extract);
        }

        /// <summary>
        /// HKDF-SHA-256 Expand: derives <paramref name="outputLength"/> bytes from a pseudorandom key.
        /// </summary>
        /// <param name="pseudorandomKey">The output of <see cref="ExtractSha256"/>, or a uniformly random key of at least 32 bytes.</param>
        /// <param name="outputLength">The number of bytes to derive, from 1 to 8160.</param>
        /// <param name="info">Optional context that separates the uses of one secret. <c>null</c> and empty are the same.</param>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="outputLength"/> is less than 1.</exception>
        /// <exception cref="CasException"><see cref="CasErrorCode.InvalidKey"/> when the key is under 32 bytes; <see cref="CasErrorCode.InvalidParameters"/> when <paramref name="outputLength"/> is over 8160.</exception>
        public byte[] ExpandSha256(byte[] pseudorandomKey, int outputLength, byte[]? info = null)
        {
            return KdfNative.Expand(pseudorandomKey, nameof(pseudorandomKey), outputLength, info, NativeMethods.hkdf_sha256_expand, "HKDF expand");
        }

        /// <summary>
        /// HKDF-SHA-256 Extract then Expand: derives <paramref name="outputLength"/> bytes from
        /// <paramref name="inputKeyMaterial"/> in one call.
        /// </summary>
        /// <param name="inputKeyMaterial">The secret input, for example a shared secret.</param>
        /// <param name="outputLength">The number of bytes to derive, from 1 to 8160.</param>
        /// <param name="salt">An optional, non-secret random value. <c>null</c> and empty both mean no salt.</param>
        /// <param name="info">Optional context that separates the uses of one secret. <c>null</c> and empty are the same.</param>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="outputLength"/> is less than 1.</exception>
        /// <exception cref="CasException"><see cref="CasErrorCode.InvalidParameters"/> when <paramref name="outputLength"/> is over 8160.</exception>
        public byte[] DeriveSha256(byte[] inputKeyMaterial, int outputLength, byte[]? salt = null, byte[]? info = null)
        {
            return KdfNative.Derive(inputKeyMaterial, outputLength, salt, info, NativeMethods.hkdf_sha256_derive);
        }

        /// <summary>
        /// HKDF-SHA-384 Extract: concentrates <paramref name="inputKeyMaterial"/> into a 48-byte
        /// pseudorandom key for <see cref="ExpandSha384"/>.
        /// </summary>
        /// <param name="inputKeyMaterial">The secret input, for example a shared secret.</param>
        /// <param name="salt">An optional, non-secret random value. <c>null</c> and empty both mean no salt.</param>
        public byte[] ExtractSha384(byte[] inputKeyMaterial, byte[]? salt = null)
        {
            return KdfNative.Extract(inputKeyMaterial, salt, NativeMethods.hkdf_sha384_extract);
        }

        /// <summary>
        /// HKDF-SHA-384 Expand: derives <paramref name="outputLength"/> bytes from a pseudorandom key.
        /// </summary>
        /// <param name="pseudorandomKey">The output of <see cref="ExtractSha384"/>, or a uniformly random key of at least 48 bytes.</param>
        /// <param name="outputLength">The number of bytes to derive, from 1 to 12240.</param>
        /// <param name="info">Optional context that separates the uses of one secret. <c>null</c> and empty are the same.</param>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="outputLength"/> is less than 1.</exception>
        /// <exception cref="CasException"><see cref="CasErrorCode.InvalidKey"/> when the key is under 48 bytes; <see cref="CasErrorCode.InvalidParameters"/> when <paramref name="outputLength"/> is over 12240.</exception>
        public byte[] ExpandSha384(byte[] pseudorandomKey, int outputLength, byte[]? info = null)
        {
            return KdfNative.Expand(pseudorandomKey, nameof(pseudorandomKey), outputLength, info, NativeMethods.hkdf_sha384_expand, "HKDF expand");
        }

        /// <summary>
        /// HKDF-SHA-384 Extract then Expand: derives <paramref name="outputLength"/> bytes from
        /// <paramref name="inputKeyMaterial"/> in one call.
        /// </summary>
        /// <param name="inputKeyMaterial">The secret input, for example a shared secret.</param>
        /// <param name="outputLength">The number of bytes to derive, from 1 to 12240.</param>
        /// <param name="salt">An optional, non-secret random value. <c>null</c> and empty both mean no salt.</param>
        /// <param name="info">Optional context that separates the uses of one secret. <c>null</c> and empty are the same.</param>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="outputLength"/> is less than 1.</exception>
        /// <exception cref="CasException"><see cref="CasErrorCode.InvalidParameters"/> when <paramref name="outputLength"/> is over 12240.</exception>
        public byte[] DeriveSha384(byte[] inputKeyMaterial, int outputLength, byte[]? salt = null, byte[]? info = null)
        {
            return KdfNative.Derive(inputKeyMaterial, outputLength, salt, info, NativeMethods.hkdf_sha384_derive);
        }

        /// <summary>
        /// HKDF-SHA-512 Extract: concentrates <paramref name="inputKeyMaterial"/> into a 64-byte
        /// pseudorandom key for <see cref="ExpandSha512"/>.
        /// </summary>
        /// <param name="inputKeyMaterial">The secret input, for example a shared secret.</param>
        /// <param name="salt">An optional, non-secret random value. <c>null</c> and empty both mean no salt.</param>
        public byte[] ExtractSha512(byte[] inputKeyMaterial, byte[]? salt = null)
        {
            return KdfNative.Extract(inputKeyMaterial, salt, NativeMethods.hkdf_sha512_extract);
        }

        /// <summary>
        /// HKDF-SHA-512 Expand: derives <paramref name="outputLength"/> bytes from a pseudorandom key.
        /// </summary>
        /// <param name="pseudorandomKey">The output of <see cref="ExtractSha512"/>, or a uniformly random key of at least 64 bytes.</param>
        /// <param name="outputLength">The number of bytes to derive, from 1 to 16320.</param>
        /// <param name="info">Optional context that separates the uses of one secret. <c>null</c> and empty are the same.</param>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="outputLength"/> is less than 1.</exception>
        /// <exception cref="CasException"><see cref="CasErrorCode.InvalidKey"/> when the key is under 64 bytes; <see cref="CasErrorCode.InvalidParameters"/> when <paramref name="outputLength"/> is over 16320.</exception>
        public byte[] ExpandSha512(byte[] pseudorandomKey, int outputLength, byte[]? info = null)
        {
            return KdfNative.Expand(pseudorandomKey, nameof(pseudorandomKey), outputLength, info, NativeMethods.hkdf_sha512_expand, "HKDF expand");
        }

        /// <summary>
        /// HKDF-SHA-512 Extract then Expand: derives <paramref name="outputLength"/> bytes from
        /// <paramref name="inputKeyMaterial"/> in one call.
        /// </summary>
        /// <param name="inputKeyMaterial">The secret input, for example a shared secret.</param>
        /// <param name="outputLength">The number of bytes to derive, from 1 to 16320.</param>
        /// <param name="salt">An optional, non-secret random value. <c>null</c> and empty both mean no salt.</param>
        /// <param name="info">Optional context that separates the uses of one secret. <c>null</c> and empty are the same.</param>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="outputLength"/> is less than 1.</exception>
        /// <exception cref="CasException"><see cref="CasErrorCode.InvalidParameters"/> when <paramref name="outputLength"/> is over 16320.</exception>
        public byte[] DeriveSha512(byte[] inputKeyMaterial, int outputLength, byte[]? salt = null, byte[]? info = null)
        {
            return KdfNative.Derive(inputKeyMaterial, outputLength, salt, info, NativeMethods.hkdf_sha512_derive);
        }
    }
}
