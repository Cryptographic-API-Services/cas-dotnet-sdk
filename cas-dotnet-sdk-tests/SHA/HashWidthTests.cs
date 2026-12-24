using CasDotnetSdk.Hashers;
using CasDotnetSdkTests.Nist;
using Xunit;

namespace CasDotnetSdkTests.Tests
{
    /// <summary>
    /// The SHA-2 and SHA-3 widths besides 256 and 512 against NIST CAVP (ShortMsg and LongMsg), and
    /// Ascon-Hash256 against NIST ACVP.
    /// </summary>
    public class HashWidthTests
    {
        private static readonly SHA2Wrapper Sha2 = new SHA2Wrapper();
        private static readonly SHAWrapper Sha3 = new SHAWrapper();
        private static readonly AsconHashWrapper Ascon = new AsconHashWrapper();

        [Theory]
        [InlineData("SHA224", 28, 65, 64)]
        [InlineData("SHA384", 48, 129, 128)]
        [InlineData("SHA512_224", 28, 129, 128)]
        [InlineData("SHA512_256", 32, 129, 128)]
        [InlineData("SHA3_224", 28, 145, 100)]
        [InlineData("SHA3_384", 48, 105, 100)]
        public void MatchesNist(string algorithm, int digestLength, int shortMessages, int longMessages)
        {
            foreach ((string kind, int expected) in new[] { ("ShortMsg", shortMessages), ("LongMsg", longMessages) })
            {
                int run = 0;
                foreach (RspRecord record in RspFile.Read($"{algorithm}{kind}.rsp", "Len"))
                {
                    // A Len = 0 record still prints one zero byte.
                    byte[] message = record.Bytes("Msg").Take(record.Int("Len") / 8).ToArray();
                    byte[] digest = record.Bytes("MD");
                    Assert.Equal(digestLength, digest.Length);
                    Assert.Equal(digest, Hash(algorithm, message));
                    Assert.True(Verify(algorithm, message, digest));
                    digest[0] ^= 1;
                    Assert.False(Verify(algorithm, message, digest));
                    run++;
                }
                NistVectors.AssertCounts($"{algorithm}{kind}.rsp", expected, 0, run, 0);
            }
        }

        // Messages that aren't whole bytes can't be passed to the SDK.
        [Fact]
        public void AsconHash256MatchesNist()
        {
            VectorSuite.Acvp("Ascon-Hash256-SP800-232", "Ascon", "Hash256", 12, 48, c =>
            {
                if (c.Int("len") % 8 != 0)
                {
                    return VectorSuite.Skip;
                }
                byte[] message = c.Hex("msg").Take(c.Int("len") / 8).ToArray();
                byte[] digest = c.Hex("md");
                return Ascon.Hash256(message).SequenceEqual(digest) && Ascon.Verify256(message, digest) ? null : "mismatched";
            });
        }

        [Theory]
        [InlineData("SHA224")]
        [InlineData("SHA384")]
        [InlineData("SHA512_224")]
        [InlineData("SHA512_256")]
        [InlineData("SHA3_224")]
        [InlineData("SHA3_384")]
        [InlineData("Ascon")]
        public void NullIsTheEmptyMessage(string algorithm)
        {
            byte[] digest = Hash(algorithm, null);
            Assert.Equal(Hash(algorithm, Array.Empty<byte>()), digest);
            Assert.True(Verify(algorithm, null, digest));
            Assert.False(Verify(algorithm, null, Array.Empty<byte>()));
            Assert.Throws<ArgumentNullException>(() => Verify(algorithm, null, null!));
        }

        private static byte[] Hash(string algorithm, byte[]? data) => algorithm switch
        {
            "SHA224" => Sha2.Hash224(data),
            "SHA384" => Sha2.Hash384(data),
            "SHA512_224" => Sha2.Hash512Truncated224(data),
            "SHA512_256" => Sha2.Hash512Truncated256(data),
            "SHA3_224" => Sha3.Hash224(data),
            "SHA3_384" => Sha3.Hash384(data),
            _ => Ascon.Hash256(data),
        };

        private static bool Verify(string algorithm, byte[]? data, byte[] digest) => algorithm switch
        {
            "SHA224" => Sha2.Verify224(data, digest),
            "SHA384" => Sha2.Verify384(data, digest),
            "SHA512_224" => Sha2.Verify512Truncated224(data, digest),
            "SHA512_256" => Sha2.Verify512Truncated256(data, digest),
            "SHA3_224" => Sha3.Verify224(data, digest),
            "SHA3_384" => Sha3.Verify384(data, digest),
            _ => Ascon.Verify256(data, digest),
        };
    }
}
