using CasCoreLib;
using CasDotnetSdk.Helpers;
using System;

namespace CasDotnetSdk.KDF
{
    /// <summary>
    /// Shared marshalling for the HKDF and X9.63 FFI functions, which all return an <c>HkdfResult</c>.
    /// </summary>
    internal static unsafe class KdfNative
    {
        internal delegate HkdfResult ExtractFn(byte* salt, nuint saltLength, byte* ikm, nuint ikmLength);
        internal delegate HkdfResult ExpandFn(byte* secret, nuint secretLength, byte* info, nuint infoLength, nuint outputLength);
        internal delegate HkdfResult DeriveFn(byte* salt, nuint saltLength, byte* ikm, nuint ikmLength, byte* info, nuint infoLength, nuint outputLength);

        internal static byte[] Extract(byte[] ikm, byte[]? salt, ExtractFn native)
        {
            ArgumentNullException.ThrowIfNull(ikm, "inputKeyMaterial");
            salt ??= Array.Empty<byte>();

            fixed (byte* saltPtr = NativePin.Of(salt))
            fixed (byte* ikmPtr = NativePin.Of(ikm))
            {
                return Read(native(saltPtr, (nuint)salt.Length, ikmPtr, (nuint)ikm.Length), "HKDF extract");
            }
        }

        internal static byte[] Expand(byte[] secret, string secretName, int outputLength, byte[]? info, ExpandFn native, string operation)
        {
            ArgumentNullException.ThrowIfNull(secret, secretName);
            CheckOutputLength(outputLength);
            info ??= Array.Empty<byte>();

            fixed (byte* secretPtr = NativePin.Of(secret))
            fixed (byte* infoPtr = NativePin.Of(info))
            {
                return Read(native(secretPtr, (nuint)secret.Length, infoPtr, (nuint)info.Length, (nuint)outputLength), operation);
            }
        }

        internal static byte[] Derive(byte[] ikm, int outputLength, byte[]? salt, byte[]? info, DeriveFn native)
        {
            ArgumentNullException.ThrowIfNull(ikm, "inputKeyMaterial");
            CheckOutputLength(outputLength);
            salt ??= Array.Empty<byte>();
            info ??= Array.Empty<byte>();

            fixed (byte* saltPtr = NativePin.Of(salt))
            fixed (byte* ikmPtr = NativePin.Of(ikm))
            fixed (byte* infoPtr = NativePin.Of(info))
            {
                return Read(native(saltPtr, (nuint)salt.Length, ikmPtr, (nuint)ikm.Length, infoPtr, (nuint)info.Length, (nuint)outputLength), "HKDF derive");
            }
        }

        // The upper limit (255 hash blocks) depends on the hash; the native layer reports it.
        private static void CheckOutputLength(int outputLength)
        {
            if (outputLength < 1)
            {
                throw new ArgumentOutOfRangeException(nameof(outputLength), outputLength, "The output length must be at least 1.");
            }
        }

        private static byte[] Read(HkdfResult result, string operation)
        {
            CasErrorHandler.ThrowIfError(result.error_code, operation);
            return NativeByteBuffer.CopyAndFree(result.key_ptr, result.length);
        }
    }
}
