using CasCoreLib;
using CasDotnetSdk.Helpers;
using CasDotnetSdk.Symmetric.Types;
using System;

namespace CasDotnetSdk.Symmetric
{
    /// <summary>
    /// Encrypts data too large to hold in memory, chunk by chunk (the STREAM construction, STREAM-BE32).
    /// <para>
    /// Write <see cref="Header"/> first, then the output of <see cref="EncryptChunk"/> for every full
    /// chunk, then the output of <see cref="Finish"/> for the last one. Each encrypted chunk is
    /// 16 bytes longer than its plaintext. The stream is incomplete until <see cref="Finish"/> has
    /// been called: that is what lets <see cref="AeadStreamDecryptor"/> detect a truncated stream.
    /// </para>
    /// <para>
    /// The chunk size and cipher are not stored in the stream, so the decryptor must be given the
    /// same ones. An instance must not be used from two threads at once.
    /// </para>
    /// </summary>
    public sealed unsafe class AeadStreamEncryptor : IDisposable
    {
        /// <summary>The largest chunk size accepted: 16 MiB.</summary>
        public const int MaxChunkSize = AeadStreamNative.MaxChunkSize;
        /// <summary>The number of bytes each encrypted chunk is longer than its plaintext.</summary>
        public const int TagLength = AeadStreamNative.TagLength;

        private readonly AeadStreamHandle _handle;
        private readonly byte[] _header;
        private bool _finished;

        /// <summary>
        /// Starts a stream with a fresh random header.
        /// </summary>
        /// <param name="cipher">The cipher to encrypt with.</param>
        /// <param name="key">A 32-byte key.</param>
        /// <param name="chunkSize">The plaintext bytes in every chunk but the last, from 1 to <see cref="MaxChunkSize"/>. Default 64 KiB.</param>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="cipher"/> or <paramref name="chunkSize"/> is outside its range.</exception>
        /// <exception cref="CasException"><see cref="CasErrorCode.InvalidKey"/> when the key is not 32 bytes.</exception>
        public AeadStreamEncryptor(AeadStreamCipher cipher, byte[] key, int chunkSize = 64 * 1024)
        {
            AeadStreamNative.CheckArguments(cipher, key, chunkSize);
            ChunkSize = chunkSize;

            fixed (byte* keyPtr = NativePin.Of(key))
            {
                StreamEncryptorNewResult result = NativeMethods.stream_encryptor_new((uint)cipher, keyPtr, (nuint)key.Length, (nuint)chunkSize);
                CasErrorHandler.ThrowIfError(result.error_code, "Stream encryption start");
                _handle = new AeadStreamHandle(result.encryptor, encrypting: true);
                _header = NativeByteBuffer.CopyAndFree(result.header_ptr, result.header_length);
            }
        }

        /// <summary>The plaintext bytes in every chunk but the last.</summary>
        public int ChunkSize { get; }

        /// <summary>
        /// The stream header (a random nonce prefix, not secret). Write it before the first chunk.
        /// Returns a new copy each time.
        /// </summary>
        public byte[] Header => (byte[])_header.Clone();

        /// <summary>
        /// Encrypts the next chunk, which must be exactly <see cref="ChunkSize"/> bytes. Pass the
        /// last chunk to <see cref="Finish"/> instead, even when it is full.
        /// </summary>
        /// <param name="chunk">Exactly <see cref="ChunkSize"/> bytes of plaintext.</param>
        /// <exception cref="ArgumentException">The chunk has another length.</exception>
        /// <exception cref="InvalidOperationException"><see cref="Finish"/> has already been called.</exception>
        /// <exception cref="ObjectDisposedException">The encryptor has been disposed.</exception>
        public byte[] EncryptChunk(byte[] chunk)
        {
            CheckUsable(chunk);
            if (chunk.Length != ChunkSize)
            {
                throw new ArgumentException($"The chunk must be exactly {ChunkSize} bytes. Pass a shorter last chunk to Finish.", nameof(chunk));
            }
            return AeadStreamNative.Run(_handle, chunk, NativeMethods.stream_encryptor_next, "Stream chunk encryption");
        }

        /// <summary>
        /// Encrypts the last chunk and ends the stream. Nothing can be encrypted after it.
        /// </summary>
        /// <param name="lastChunk">From 0 to <see cref="ChunkSize"/> bytes of plaintext.</param>
        /// <exception cref="ArgumentException">The chunk is longer than <see cref="ChunkSize"/>.</exception>
        /// <exception cref="InvalidOperationException"><see cref="Finish"/> has already been called.</exception>
        /// <exception cref="ObjectDisposedException">The encryptor has been disposed.</exception>
        public byte[] Finish(byte[] lastChunk)
        {
            CheckUsable(lastChunk);
            if (lastChunk.Length > ChunkSize)
            {
                throw new ArgumentException($"The last chunk must be at most {ChunkSize} bytes.", nameof(lastChunk));
            }
            // The native call ends the stream whatever its outcome.
            _finished = true;
            return AeadStreamNative.Run(_handle, lastChunk, NativeMethods.stream_encryptor_last, "Stream final chunk encryption");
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
                throw new ObjectDisposedException(nameof(AeadStreamEncryptor));
            }
            if (_finished)
            {
                throw new InvalidOperationException("The stream is finished. Start a new encryptor for another stream.");
            }
        }
    }
}
