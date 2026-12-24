using CasCoreLib;
using CasDotnetSdk.Helpers;
using CasDotnetSdk.Symmetric.Types;
using System;

namespace CasDotnetSdk.Symmetric
{
    /// <summary>
    /// Decrypts a stream from <see cref="AeadStreamEncryptor"/>, chunk by chunk.
    /// <para>
    /// Every chunk is authenticated, and reordered, dropped, repeated or changed chunks are rejected.
    /// A truncated stream is only detected by <see cref="Finish"/>: <b>don't act on the plaintext as a
    /// whole until <see cref="Finish"/> has succeeded.</b> After any failure the stream can't be continued.
    /// </para>
    /// <para>
    /// An instance must not be used from two threads at once.
    /// </para>
    /// </summary>
    public sealed unsafe class AeadStreamDecryptor : IDisposable
    {
        private readonly AeadStreamHandle _handle;
        private bool _finished;

        /// <summary>
        /// Starts decrypting a stream.
        /// </summary>
        /// <param name="cipher">The cipher the stream was encrypted with.</param>
        /// <param name="key">The 32-byte key the stream was encrypted with.</param>
        /// <param name="header">The <see cref="AeadStreamEncryptor.Header"/> of the stream.</param>
        /// <param name="chunkSize">The chunk size the stream was encrypted with. Default 64 KiB.</param>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="cipher"/> or <paramref name="chunkSize"/> is outside its range.</exception>
        /// <exception cref="CasException"><see cref="CasErrorCode.InvalidKey"/> when the key is not 32 bytes; <see cref="CasErrorCode.InvalidNonce"/> when the header has the wrong length for the cipher.</exception>
        public AeadStreamDecryptor(AeadStreamCipher cipher, byte[] key, byte[] header, int chunkSize = 64 * 1024)
        {
            AeadStreamNative.CheckArguments(cipher, key, chunkSize);
            ArgumentNullException.ThrowIfNull(header);
            ChunkSize = chunkSize;

            fixed (byte* keyPtr = NativePin.Of(key))
            fixed (byte* headerPtr = NativePin.Of(header))
            {
                StreamDecryptorNewResult result = NativeMethods.stream_decryptor_new((uint)cipher, keyPtr, (nuint)key.Length, headerPtr, (nuint)header.Length, (nuint)chunkSize);
                CasErrorHandler.ThrowIfError(result.error_code, "Stream decryption start");
                _handle = new AeadStreamHandle(result.decryptor, encrypting: false);
            }
        }

        /// <summary>The plaintext bytes in every chunk but the last.</summary>
        public int ChunkSize { get; }

        /// <summary>The bytes in every encrypted chunk but the last: <see cref="ChunkSize"/> plus the 16-byte tag.</summary>
        public int EncryptedChunkSize => ChunkSize + AeadStreamNative.TagLength;

        /// <summary>
        /// Decrypts the next chunk, which must be exactly <see cref="EncryptedChunkSize"/> bytes. Pass
        /// the last chunk to <see cref="Finish"/> instead, even when it is full.
        /// </summary>
        /// <param name="chunk">An output of <see cref="AeadStreamEncryptor.EncryptChunk"/>, in order.</param>
        /// <exception cref="ArgumentException">The chunk has another length.</exception>
        /// <exception cref="InvalidOperationException"><see cref="Finish"/> has already been called.</exception>
        /// <exception cref="ObjectDisposedException">The decryptor has been disposed.</exception>
        /// <exception cref="CasException"><see cref="CasErrorCode.DecryptionFailed"/> when the chunk doesn't authenticate, or an earlier one didn't.</exception>
        public byte[] DecryptChunk(byte[] chunk)
        {
            CheckUsable(chunk);
            if (chunk.Length != EncryptedChunkSize)
            {
                throw new ArgumentException($"The chunk must be exactly {EncryptedChunkSize} bytes. Pass the last chunk to Finish.", nameof(chunk));
            }
            return AeadStreamNative.Run(_handle, chunk, NativeMethods.stream_decryptor_next, "Stream chunk decryption");
        }

        /// <summary>
        /// Decrypts the last chunk. When this succeeds the whole stream is authentic and complete.
        /// </summary>
        /// <param name="lastChunk">The output of <see cref="AeadStreamEncryptor.Finish"/>.</param>
        /// <exception cref="ArgumentException">The chunk is shorter than a tag or longer than <see cref="EncryptedChunkSize"/>.</exception>
        /// <exception cref="InvalidOperationException"><see cref="Finish"/> has already been called.</exception>
        /// <exception cref="ObjectDisposedException">The decryptor has been disposed.</exception>
        /// <exception cref="CasException"><see cref="CasErrorCode.DecryptionFailed"/> when the chunk doesn't authenticate, isn't the last one of its stream, or an earlier chunk failed.</exception>
        public byte[] Finish(byte[] lastChunk)
        {
            CheckUsable(lastChunk);
            if (lastChunk.Length < AeadStreamNative.TagLength || lastChunk.Length > EncryptedChunkSize)
            {
                throw new ArgumentException($"The last chunk must be between {AeadStreamNative.TagLength} and {EncryptedChunkSize} bytes.", nameof(lastChunk));
            }
            // The native call ends the stream whatever its outcome.
            _finished = true;
            return AeadStreamNative.Run(_handle, lastChunk, NativeMethods.stream_decryptor_last, "Stream final chunk decryption");
        }

        /// <summary>
        /// Releases and wipes the native state. Disposing before <see cref="Finish"/> abandons the stream.
        /// </summary>
        public void Dispose()
        {
            _handle.Dispose();
        }

        private void CheckUsable(byte[] chunk)
        {
            ArgumentNullException.ThrowIfNull(chunk);
            if (_handle.IsClosed)
            {
                throw new ObjectDisposedException(nameof(AeadStreamDecryptor));
            }
            if (_finished)
            {
                throw new InvalidOperationException("The stream is finished. Start a new decryptor for another stream.");
            }
        }
    }
}
