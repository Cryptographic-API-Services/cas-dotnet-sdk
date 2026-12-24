using CasCoreLib;
using CasDotnetSdk.Helpers;
using CasDotnetSdk.Symmetric.Types;
using Microsoft.Win32.SafeHandles;
using System;

namespace CasDotnetSdk.Symmetric
{
    /// <summary>
    /// Owns a native stream's state, so it is released even when the caller forgets to dispose the
    /// encryptor or decryptor. The native handle is a number, not a pointer: a finished or freed one
    /// is rejected with an error, and freeing it twice is harmless.
    /// </summary>
    internal sealed class AeadStreamHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        private readonly bool _encrypting;

        // Every supported platform is 64-bit, so the 64-bit handle fits in an IntPtr.
        internal AeadStreamHandle(ulong handle, bool encrypting) : base(ownsHandle: true)
        {
            _encrypting = encrypting;
            SetHandle(checked((IntPtr)(long)handle));
        }

        internal ulong Value => (ulong)(long)handle;

        protected override bool ReleaseHandle()
        {
            if (_encrypting)
            {
                NativeMethods.stream_encryptor_free(Value);
            }
            else
            {
                NativeMethods.stream_decryptor_free(Value);
            }
            return true;
        }
    }

    /// <summary>
    /// Shared argument checks and marshalling for the two stream classes.
    /// </summary>
    internal static unsafe class AeadStreamNative
    {
        internal const int MaxChunkSize = 16 * 1024 * 1024;
        internal const int TagLength = 16;

        internal delegate StreamChunkResult ChunkFn(ulong handle, byte* chunk, nuint chunkLength);

        internal static void CheckArguments(AeadStreamCipher cipher, byte[] key, int chunkSize)
        {
            if (!Enum.IsDefined(cipher))
            {
                throw new ArgumentOutOfRangeException(nameof(cipher), cipher, "Unknown stream cipher.");
            }
            ArgumentNullException.ThrowIfNull(key);
            if (chunkSize < 1 || chunkSize > MaxChunkSize)
            {
                throw new ArgumentOutOfRangeException(nameof(chunkSize), chunkSize, $"The chunk size must be between 1 and {MaxChunkSize}.");
            }
        }

        internal static byte[] Run(AeadStreamHandle handle, byte[] chunk, ChunkFn native, string operation)
        {
            // Keeps the native state alive for the whole call, even if another thread disposes it.
            bool added = false;
            try
            {
                handle.DangerousAddRef(ref added);
                fixed (byte* chunkPtr = NativePin.Of(chunk))
                {
                    StreamChunkResult result = native(handle.Value, chunkPtr, (nuint)chunk.Length);
                    CasErrorHandler.ThrowIfError(result.error_code, operation);
                    return NativeByteBuffer.CopyAndFree(result.bytes_ptr, result.length);
                }
            }
            finally
            {
                if (added)
                {
                    handle.DangerousRelease();
                }
            }
        }
    }
}
