using CasCoreLib;
using CasDotnetSdk.Helpers;
using System;

namespace CasDotnetSdk.Sponges
{
    /// <summary>
    /// Extendable-output functions: hashes that return as many bytes as you ask for. A shorter
    /// output is a prefix of a longer one for the same input, so don't use two lengths as if they
    /// were unrelated values.
    /// <para>
    /// A customization string separates the uses of one function: the same input under different
    /// strings gives unrelated outputs.
    /// </para>
    /// </summary>
    public unsafe class XofWrapper
    {
        /// <summary>The largest output length accepted: 1 MiB.</summary>
        public const int MaxOutputLength = 1024 * 1024;
        /// <summary>The longest Ascon-CXOF128 customization string accepted, in bytes.</summary>
        public const int MaxAsconCustomizationLength = 256;

        private delegate XofResult HashFn(byte* data, nuint dataLength, nuint outputLength);
        private delegate XofResult CustomizedFn(byte* data, nuint dataLength, byte* customization, nuint customizationLength, nuint outputLength);
        private delegate XofResult NamedFn(byte* data, nuint dataLength, byte* functionName, nuint functionNameLength, byte* customization, nuint customizationLength, nuint outputLength);

        public XofWrapper()
        {
        }

        /// <summary>
        /// Hashes data with SHAKE128 (FIPS 202).
        /// </summary>
        /// <param name="data">The data to hash. May be empty.</param>
        /// <param name="outputLength">The number of bytes to return, from 1 to <see cref="MaxOutputLength"/>.</param>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="outputLength"/> is outside its range.</exception>
        public byte[] Shake128(byte[] data, int outputLength)
        {
            return Hash(data, outputLength, NativeMethods.shake128_hash);
        }

        /// <summary>
        /// Hashes data with SHAKE256 (FIPS 202).
        /// </summary>
        /// <param name="data">The data to hash. May be empty.</param>
        /// <param name="outputLength">The number of bytes to return, from 1 to <see cref="MaxOutputLength"/>.</param>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="outputLength"/> is outside its range.</exception>
        public byte[] Shake256(byte[] data, int outputLength)
        {
            return Hash(data, outputLength, NativeMethods.shake256_hash);
        }

        /// <summary>
        /// Hashes data with TurboSHAKE128 (RFC 9861), with the domain separation byte 0x1F.
        /// </summary>
        /// <param name="data">The data to hash. May be empty.</param>
        /// <param name="outputLength">The number of bytes to return, from 1 to <see cref="MaxOutputLength"/>.</param>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="outputLength"/> is outside its range.</exception>
        public byte[] TurboShake128(byte[] data, int outputLength)
        {
            return Hash(data, outputLength, NativeMethods.turboshake128_hash);
        }

        /// <summary>
        /// Hashes data with TurboSHAKE256 (RFC 9861), with the domain separation byte 0x1F.
        /// </summary>
        /// <param name="data">The data to hash. May be empty.</param>
        /// <param name="outputLength">The number of bytes to return, from 1 to <see cref="MaxOutputLength"/>.</param>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="outputLength"/> is outside its range.</exception>
        public byte[] TurboShake256(byte[] data, int outputLength)
        {
            return Hash(data, outputLength, NativeMethods.turboshake256_hash);
        }

        /// <summary>
        /// Hashes data with Ascon-XOF128 (NIST SP 800-232).
        /// </summary>
        /// <param name="data">The data to hash. May be empty.</param>
        /// <param name="outputLength">The number of bytes to return, from 1 to <see cref="MaxOutputLength"/>.</param>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="outputLength"/> is outside its range.</exception>
        public byte[] AsconXof128(byte[] data, int outputLength)
        {
            return Hash(data, outputLength, NativeMethods.ascon_xof128_hash);
        }

        /// <summary>
        /// Hashes data with cSHAKE128 (NIST SP 800-185). With no customization string and no function
        /// name it equals SHAKE128.
        /// </summary>
        /// <param name="data">The data to hash. May be empty.</param>
        /// <param name="outputLength">The number of bytes to return, from 1 to <see cref="MaxOutputLength"/>.</param>
        /// <param name="customization">Optional customization string (S). <c>null</c> and empty are the same.</param>
        /// <param name="functionName">The function name (N). It is reserved for functions NIST defines on cSHAKE, such as KMAC: applications should leave it out.</param>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="outputLength"/> is outside its range.</exception>
        public byte[] CShake128(byte[] data, int outputLength, byte[]? customization = null, byte[]? functionName = null)
        {
            return HashNamed(data, outputLength, customization, functionName, NativeMethods.cshake128_hash_with_function_name);
        }

        /// <summary>
        /// Hashes data with cSHAKE256 (NIST SP 800-185). With no customization string and no function
        /// name it equals SHAKE256.
        /// </summary>
        /// <param name="data">The data to hash. May be empty.</param>
        /// <param name="outputLength">The number of bytes to return, from 1 to <see cref="MaxOutputLength"/>.</param>
        /// <param name="customization">Optional customization string (S). <c>null</c> and empty are the same.</param>
        /// <param name="functionName">The function name (N). It is reserved for functions NIST defines on cSHAKE, such as KMAC: applications should leave it out.</param>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="outputLength"/> is outside its range.</exception>
        public byte[] CShake256(byte[] data, int outputLength, byte[]? customization = null, byte[]? functionName = null)
        {
            return HashNamed(data, outputLength, customization, functionName, NativeMethods.cshake256_hash_with_function_name);
        }

        /// <summary>
        /// Hashes data with KT128 (KangarooTwelve, RFC 9861).
        /// </summary>
        /// <param name="data">The data to hash. May be empty.</param>
        /// <param name="outputLength">The number of bytes to return, from 1 to <see cref="MaxOutputLength"/>.</param>
        /// <param name="customization">Optional customization string. <c>null</c> and empty are the same.</param>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="outputLength"/> is outside its range.</exception>
        public byte[] Kt128(byte[] data, int outputLength, byte[]? customization = null)
        {
            return HashCustomized(data, outputLength, customization, NativeMethods.kt128_hash);
        }

        /// <summary>
        /// Hashes data with KT256 (RFC 9861).
        /// </summary>
        /// <param name="data">The data to hash. May be empty.</param>
        /// <param name="outputLength">The number of bytes to return, from 1 to <see cref="MaxOutputLength"/>.</param>
        /// <param name="customization">Optional customization string. <c>null</c> and empty are the same.</param>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="outputLength"/> is outside its range.</exception>
        public byte[] Kt256(byte[] data, int outputLength, byte[]? customization = null)
        {
            return HashCustomized(data, outputLength, customization, NativeMethods.kt256_hash);
        }

        /// <summary>
        /// Hashes data with Ascon-CXOF128 (NIST SP 800-232).
        /// </summary>
        /// <param name="data">The data to hash. May be empty.</param>
        /// <param name="outputLength">The number of bytes to return, from 1 to <see cref="MaxOutputLength"/>.</param>
        /// <param name="customization">Optional customization string of at most <see cref="MaxAsconCustomizationLength"/> bytes. <c>null</c> and empty are the same.</param>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="outputLength"/> is outside its range.</exception>
        /// <exception cref="CasException"><see cref="CasErrorCode.InvalidParameters"/> when the customization string is too long.</exception>
        public byte[] AsconCxof128(byte[] data, int outputLength, byte[]? customization = null)
        {
            return HashCustomized(data, outputLength, customization, NativeMethods.ascon_cxof128_hash);
        }

        private static byte[] Hash(byte[] data, int outputLength, HashFn native)
        {
            Check(data, outputLength);

            fixed (byte* dataPtr = NativePin.Of(data))
            {
                return Read(native(dataPtr, (nuint)data.Length, (nuint)outputLength));
            }
        }

        private static byte[] HashCustomized(byte[] data, int outputLength, byte[]? customization, CustomizedFn native)
        {
            Check(data, outputLength);
            customization ??= Array.Empty<byte>();

            fixed (byte* dataPtr = NativePin.Of(data))
            fixed (byte* customizationPtr = NativePin.Of(customization))
            {
                return Read(native(dataPtr, (nuint)data.Length, customizationPtr, (nuint)customization.Length, (nuint)outputLength));
            }
        }

        private static byte[] HashNamed(byte[] data, int outputLength, byte[]? customization, byte[]? functionName, NamedFn native)
        {
            Check(data, outputLength);
            customization ??= Array.Empty<byte>();
            functionName ??= Array.Empty<byte>();

            fixed (byte* dataPtr = NativePin.Of(data))
            fixed (byte* functionNamePtr = NativePin.Of(functionName))
            fixed (byte* customizationPtr = NativePin.Of(customization))
            {
                return Read(native(dataPtr, (nuint)data.Length, functionNamePtr, (nuint)functionName.Length, customizationPtr, (nuint)customization.Length, (nuint)outputLength));
            }
        }

        private static void Check(byte[] data, int outputLength)
        {
            ArgumentNullException.ThrowIfNull(data);
            if (outputLength < 1 || outputLength > MaxOutputLength)
            {
                throw new ArgumentOutOfRangeException(nameof(outputLength), outputLength, $"The output length must be between 1 and {MaxOutputLength}.");
            }
        }

        private static byte[] Read(XofResult result)
        {
            CasErrorHandler.ThrowIfError(result.error_code, "Extendable-output hash");
            return NativeByteBuffer.CopyAndFree(result.output_ptr, result.length);
        }
    }
}
