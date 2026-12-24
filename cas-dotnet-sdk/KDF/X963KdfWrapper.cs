using CasCoreLib;
using CasDotnetSdk.Helpers;
using System;

namespace CasDotnetSdk.KDF
{
    /// <summary>
    /// The ANSI X9.63 key derivation function with SHA-256 and SHA-512, for protocols that require
    /// it, such as ECIES. Prefer <see cref="HkdfWrapper"/> for new designs.
    /// </summary>
    public unsafe class X963KdfWrapper
    {
        public X963KdfWrapper()
        {
        }

        /// <summary>
        /// Derives <paramref name="outputLength"/> bytes from a shared secret with X9.63 and SHA-256.
        /// The result is secret: clear it with <c>CryptographicOperations.ZeroMemory</c> when you are done.
        /// </summary>
        /// <param name="sharedSecret">The shared secret (<c>Z</c>). Must not be empty.</param>
        /// <param name="outputLength">The number of bytes to derive, from 1 to 8160.</param>
        /// <param name="sharedInfo">Optional shared info. <c>null</c> and empty are the same.</param>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="outputLength"/> is less than 1.</exception>
        /// <exception cref="CasException"><see cref="CasErrorCode.InvalidKey"/> when the secret is empty; <see cref="CasErrorCode.InvalidParameters"/> when <paramref name="outputLength"/> is over 8160.</exception>
        public byte[] DeriveSha256(byte[] sharedSecret, int outputLength, byte[]? sharedInfo = null)
        {
            return KdfNative.Expand(sharedSecret, nameof(sharedSecret), outputLength, sharedInfo, NativeMethods.x963_kdf_sha256_derive, "X9.63 KDF");
        }

        /// <summary>
        /// Derives <paramref name="outputLength"/> bytes from a shared secret with X9.63 and SHA-512.
        /// The result is secret: clear it with <c>CryptographicOperations.ZeroMemory</c> when you are done.
        /// </summary>
        /// <param name="sharedSecret">The shared secret (<c>Z</c>). Must not be empty.</param>
        /// <param name="outputLength">The number of bytes to derive, from 1 to 16320.</param>
        /// <param name="sharedInfo">Optional shared info. <c>null</c> and empty are the same.</param>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="outputLength"/> is less than 1.</exception>
        /// <exception cref="CasException"><see cref="CasErrorCode.InvalidKey"/> when the secret is empty; <see cref="CasErrorCode.InvalidParameters"/> when <paramref name="outputLength"/> is over 16320.</exception>
        public byte[] DeriveSha512(byte[] sharedSecret, int outputLength, byte[]? sharedInfo = null)
        {
            return KdfNative.Expand(sharedSecret, nameof(sharedSecret), outputLength, sharedInfo, NativeMethods.x963_kdf_sha512_derive, "X9.63 KDF");
        }
    }
}
