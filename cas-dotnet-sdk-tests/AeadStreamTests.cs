using System.Buffers.Binary;
using CasDotnetSdk.Helpers;
using CasDotnetSdk.Symmetric;
using CasDotnetSdk.Symmetric.Types;
using Xunit;

namespace CasDotnetSdkTests.Tests
{
    public class AeadStreamTests
    {
        private const int ChunkSize = 64;
        private static readonly byte[] Key = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();

        public static IEnumerable<object[]> Ciphers() => Enum.GetValues<AeadStreamCipher>().Select(c => new object[] { c });

        [Theory]
        [MemberData(nameof(Ciphers))]
        public void RoundTripsEveryLength(AeadStreamCipher cipher)
        {
            foreach (int length in new[] { 0, 1, ChunkSize - 1, ChunkSize, ChunkSize + 1, 3 * ChunkSize, 3 * ChunkSize + 5 })
            {
                byte[] plaintext = Plaintext(length);
                (byte[] header, List<byte[]> chunks) = Encrypt(cipher, plaintext);
                Assert.Equal(cipher == AeadStreamCipher.XChaCha20Poly1305 ? 19 : 7, header.Length);
                Assert.Equal(plaintext, Decrypt(cipher, header, chunks));
            }
        }

        // STREAM-BE32 is the plain AEAD under the nonce prefix || counter (32-bit big-endian) ||
        // last-chunk flag, so the one-shot wrappers must open each chunk.
        [Theory]
        [InlineData(AeadStreamCipher.Aes256Gcm)]
        [InlineData(AeadStreamCipher.ChaCha20Poly1305)]
        [InlineData(AeadStreamCipher.XChaCha20Poly1305)]
        public void ChunksFollowTheStreamConstruction(AeadStreamCipher cipher)
        {
            byte[] plaintext = Plaintext(2 * ChunkSize + 5);
            (byte[] header, List<byte[]> chunks) = Encrypt(cipher, plaintext);
            Assert.Equal(3, chunks.Count);
            var opened = new List<byte>();
            for (int i = 0; i < chunks.Count; i++)
            {
                byte[] nonce = new byte[header.Length + 5];
                header.CopyTo(nonce, 0);
                BinaryPrimitives.WriteUInt32BigEndian(nonce.AsSpan(header.Length), (uint)i);
                nonce[^1] = (byte)(i == chunks.Count - 1 ? 1 : 0);
                opened.AddRange(cipher switch
                {
                    AeadStreamCipher.Aes256Gcm => new AESWrapper().Aes256Decrypt(nonce, Key, chunks[i]),
                    AeadStreamCipher.ChaCha20Poly1305 => new ChaCha20Poly1305Wrapper().ChaCha20Poly1305Decrypt(nonce, Key, chunks[i]),
                    _ => new AeadWrapper().Open(AeadMode.XChaCha20Poly1305, Key, nonce.Concat(chunks[i]).ToArray()),
                });
            }
            Assert.Equal(plaintext, opened);
        }

        [Theory]
        [MemberData(nameof(Ciphers))]
        public void RejectsTruncatedReorderedRepeatedAndChangedStreams(AeadStreamCipher cipher)
        {
            (byte[] header, List<byte[]> chunks) = Encrypt(cipher, Plaintext(4 * ChunkSize));
            Assert.Equal(4, chunks.Count);

            AssertRejected(cipher, header, chunks.Take(3));
            AssertRejected(cipher, header, new[] { chunks[1], chunks[0], chunks[2], chunks[3] });
            AssertRejected(cipher, header, new[] { chunks[0], chunks[0], chunks[1], chunks[2], chunks[3] });
            AssertRejected(cipher, header, chunks.Skip(1));

            byte[] changed = (byte[])chunks[1].Clone();
            changed[0] ^= 1;
            AssertRejected(cipher, header, new[] { chunks[0], changed, chunks[2], chunks[3] });

            byte[] otherHeader = (byte[])header.Clone();
            otherHeader[0] ^= 1;
            AssertRejected(cipher, otherHeader, chunks);
        }

        [Fact]
        public void AFailedChunkEndsDecryption()
        {
            (byte[] header, List<byte[]> chunks) = Encrypt(AeadStreamCipher.Aes256Gcm, Plaintext(2 * ChunkSize));
            using var decryptor = new AeadStreamDecryptor(AeadStreamCipher.Aes256Gcm, Key, header, ChunkSize);
            Assert.Equal(CasErrorCode.DecryptionFailed, Assert.Throws<CasException>(() => decryptor.DecryptChunk(new byte[ChunkSize + 16])).ErrorCode);
            // The genuine chunk is refused too.
            Assert.Equal(CasErrorCode.DecryptionFailed, Assert.Throws<CasException>(() => decryptor.DecryptChunk(chunks[0])).ErrorCode);
        }

        [Fact]
        public void FinishedAndDisposedStreamsRefuseMoreChunks()
        {
            byte[] chunk = new byte[ChunkSize];
            var encryptor = new AeadStreamEncryptor(AeadStreamCipher.ChaCha20Poly1305, Key, ChunkSize);
            byte[] last = encryptor.Finish(chunk);
            Assert.Throws<InvalidOperationException>(() => encryptor.EncryptChunk(chunk));
            Assert.Throws<InvalidOperationException>(() => encryptor.Finish(chunk));
            encryptor.Dispose();
            encryptor.Dispose();
            Assert.Throws<ObjectDisposedException>(() => encryptor.EncryptChunk(chunk));

            var decryptor = new AeadStreamDecryptor(AeadStreamCipher.ChaCha20Poly1305, Key, encryptor.Header, ChunkSize);
            Assert.Equal(chunk, decryptor.Finish(last));
            Assert.Throws<InvalidOperationException>(() => decryptor.Finish(last));
            decryptor.Dispose();
            Assert.Throws<ObjectDisposedException>(() => decryptor.Finish(last));
        }

        [Fact]
        public void ChecksItsArguments()
        {
            const AeadStreamCipher Cipher = AeadStreamCipher.XChaCha20Poly1305;
            Assert.Throws<ArgumentOutOfRangeException>(() => new AeadStreamEncryptor((AeadStreamCipher)3, Key));
            Assert.Throws<ArgumentOutOfRangeException>(() => new AeadStreamEncryptor(Cipher, Key, 0));
            Assert.Throws<ArgumentOutOfRangeException>(() => new AeadStreamEncryptor(Cipher, Key, AeadStreamEncryptor.MaxChunkSize + 1));
            Assert.Throws<ArgumentNullException>(() => new AeadStreamEncryptor(Cipher, null!));
            Assert.Equal(CasErrorCode.InvalidKey, Assert.Throws<CasException>(() => new AeadStreamEncryptor(Cipher, new byte[31])).ErrorCode);
            Assert.Throws<ArgumentNullException>(() => new AeadStreamDecryptor(Cipher, Key, null!));
            Assert.Equal(CasErrorCode.InvalidNonce, Assert.Throws<CasException>(() => new AeadStreamDecryptor(Cipher, Key, new byte[7])).ErrorCode);

            using var encryptor = new AeadStreamEncryptor(Cipher, Key, ChunkSize);
            Assert.Throws<ArgumentNullException>(() => encryptor.EncryptChunk(null!));
            Assert.Throws<ArgumentException>(() => encryptor.EncryptChunk(new byte[ChunkSize - 1]));
            Assert.Throws<ArgumentException>(() => encryptor.Finish(new byte[ChunkSize + 1]));
            // A refused argument doesn't end the stream.
            byte[] last = encryptor.Finish(new byte[3]);

            using var decryptor = new AeadStreamDecryptor(Cipher, Key, encryptor.Header, ChunkSize);
            Assert.Throws<ArgumentException>(() => decryptor.DecryptChunk(last));
            Assert.Throws<ArgumentException>(() => decryptor.Finish(new byte[15]));
            Assert.Equal(new byte[3], decryptor.Finish(last));
        }

        private static byte[] Plaintext(int length) => Enumerable.Range(0, length).Select(i => (byte)(i * 7)).ToArray();

        private static (byte[] Header, List<byte[]> Chunks) Encrypt(AeadStreamCipher cipher, byte[] plaintext)
        {
            using var encryptor = new AeadStreamEncryptor(cipher, Key, ChunkSize);
            var chunks = new List<byte[]>();
            int offset = 0;
            for (; plaintext.Length - offset > ChunkSize; offset += ChunkSize)
            {
                chunks.Add(encryptor.EncryptChunk(plaintext.AsSpan(offset, ChunkSize).ToArray()));
            }
            chunks.Add(encryptor.Finish(plaintext.AsSpan(offset).ToArray()));
            return (encryptor.Header, chunks);
        }

        private static byte[] Decrypt(AeadStreamCipher cipher, byte[] header, IEnumerable<byte[]> chunks)
        {
            using var decryptor = new AeadStreamDecryptor(cipher, Key, header, ChunkSize);
            byte[][] all = chunks.ToArray();
            var plaintext = new List<byte>();
            foreach (byte[] chunk in all.Take(all.Length - 1))
            {
                plaintext.AddRange(decryptor.DecryptChunk(chunk));
            }
            plaintext.AddRange(decryptor.Finish(all[^1]));
            return plaintext.ToArray();
        }

        private static void AssertRejected(AeadStreamCipher cipher, byte[] header, IEnumerable<byte[]> chunks)
        {
            Assert.Equal(CasErrorCode.DecryptionFailed, Assert.Throws<CasException>(() => Decrypt(cipher, header, chunks)).ErrorCode);
        }
    }
}
