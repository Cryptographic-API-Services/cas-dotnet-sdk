using CasCoreLib;
using CasDotnetSdk.Helpers;
using System;

namespace CasDotnetSdk.Randomness
{
    /// <summary>
    /// Random bytes from the operating system's random number generator, the source the native
    /// library draws its own keys, nonces and salts from. Use it for keys you supply yourself,
    /// such as HMAC and HKDF keys. .NET's <c>RandomNumberGenerator.GetBytes</c> is just as suitable.
    /// </summary>
    public unsafe class RandomBytesWrapper
    {
        /// <summary>The largest <c>length</c> accepted by <see cref="GetBytes"/>: 1 MiB.</summary>
        public const int MaxLength = 1024 * 1024;

        public RandomBytesWrapper()
        {
        }

        /// <summary>
        /// Returns <paramref name="length"/> random bytes. When they are a key, clear them with
        /// <c>CryptographicOperations.ZeroMemory</c> when you are done.
        /// </summary>
        /// <param name="length">The number of bytes, from 0 to <see cref="MaxLength"/>.</param>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="length"/> is outside its range.</exception>
        /// <exception cref="CasException"><see cref="CasErrorCode.RngFailed"/> when the operating system's generator fails.</exception>
        public byte[] GetBytes(int length)
        {
            if (length < 0 || length > MaxLength)
            {
                throw new ArgumentOutOfRangeException(nameof(length), length, $"The length must be between 0 and {MaxLength}.");
            }

            RandomBytesResult result = NativeMethods.os_random_bytes((nuint)length);
            CasErrorHandler.ThrowIfError(result.error_code, "Random byte generation");
            return NativeByteBuffer.CopyAndFree(result.bytes_ptr, result.length);
        }
    }
}
