using CasDotnetSdk.Hashers;
using CasDotnetSdk.Helpers;
using CasDotnetSdkTests.Nist;
using Xunit;

namespace CasDotnetSdkTests.Tests
{
    /// <summary>
    /// HMAC with SHA-384, SHA-512 and SHA-3, and AES-CMAC, against Wycheproof and NIST vectors.
    /// HMAC-SHA-256 is covered by <c>NistHmacTests</c> and <c>HmacWycheproofTests</c>.
    /// </summary>
    public class MacWrapperTests
    {
        private static readonly HmacWrapper Hmac = new HmacWrapper();
        private static readonly CmacWrapper Cmac = new CmacWrapper();

        // The SDK always returns the full tag, so a truncated one is compared with its prefix, and
        // must be refused by verify.
        [Theory]
        [InlineData("sha384", 48)]
        [InlineData("sha512", 64)]
        [InlineData("sha3_256", 32)]
        [InlineData("sha3_384", 48)]
        [InlineData("sha3_512", 64)]
        public void HmacMatchesWycheproof(string hash, int tagLength)
        {
            VectorSuite.Wycheproof($"wycheproof_hmac_{hash}.json", 174, 0, (_, t) =>
                CheckTag(Sign(hash, t.Hex("key"), t.Hex("msg")), t.Hex("tag"), t.Text("result") == "valid", tagLength,
                    tag => Verify(hash, t.Hex("key"), t.Hex("msg"), tag)));
        }

        // CAVP HMAC.rsp: [L=48] is HMAC-SHA-384 and [L=64] is HMAC-SHA-512.
        [Theory]
        [InlineData("sha384", 48)]
        [InlineData("sha512", 64)]
        public void HmacMatchesNist(string hash, int tagLength)
        {
            int run = 0;
            int skipped = 0;
            foreach (RspRecord record in RspFile.Read("HMAC.rsp"))
            {
                if (record.Int("L") != tagLength)
                {
                    skipped++;
                    continue;
                }
                run++;
                byte[] key = record.Bytes("Key");
                byte[] message = record.Bytes("Msg");
                string? failure = CheckTag(Sign(hash, key, message), record.Bytes("Mac"), true, tagLength, tag => Verify(hash, key, message, tag));
                Assert.True(failure == null, $"{record}: {failure}");
            }
            NistVectors.AssertCounts($"HMAC.rsp ({hash})", hash == "sha384" ? 300 : 375, hash == "sha384" ? 1275 : 1200, run, skipped);
        }

        [Theory]
        [InlineData("sha384")]
        [InlineData("sha512")]
        [InlineData("sha3_256")]
        [InlineData("sha3_384")]
        [InlineData("sha3_512")]
        public void HmacChecksItsArguments(string hash)
        {
            byte[] key = { 1 };
            byte[] message = Array.Empty<byte>();
            Assert.True(Verify(hash, key, message, Sign(hash, key, message)));
            Assert.False(Verify(hash, key, message, Array.Empty<byte>()));
            Assert.Throws<ArgumentException>(() => Sign(hash, Array.Empty<byte>(), message));
            Assert.Throws<ArgumentNullException>(() => Sign(hash, null!, message));
            Assert.Throws<ArgumentNullException>(() => Sign(hash, key, null!));
            Assert.Throws<ArgumentNullException>(() => Verify(hash, key, message, null!));
        }

        // Skips AES-192, which the SDK doesn't have. Keys of an invalid length must be refused.
        [Fact]
        public void CmacMatchesWycheproof()
        {
            VectorSuite.Wycheproof("wycheproof_aes_cmac.json", 209, 102, (g, t) =>
            {
                byte[] key = t.Hex("key");
                byte[] message = t.Hex("msg");
                if (key.Length == 24)
                {
                    return VectorSuite.Skip;
                }
                if (key.Length != 16 && key.Length != 32)
                {
                    Assert.Equal(CasErrorCode.InvalidKey, Assert.Throws<CasException>(() => Cmac.Aes128CmacSign(key, message)).ErrorCode);
                    Assert.Equal(CasErrorCode.InvalidKey, Assert.Throws<CasException>(() => Cmac.Aes256CmacSign(key, message)).ErrorCode);
                    return null;
                }
                return CheckTag(CmacSign(key, message), t.Hex("tag"), t.Text("result") == "valid", 16, tag => CmacVerify(key, message, tag));
            });
        }

        [Fact]
        public void CmacMatchesNist()
        {
            VectorSuite.Acvp("CMAC-AES-1.0", "CMAC-AES", null, 504, 252, c =>
            {
                if (c.Int("keyLen") == 192)
                {
                    return VectorSuite.Skip;
                }
                byte[] key = c.Hex("key");
                byte[] message = c.Hex("message");
                bool valid = c.String("direction") == "gen" || c.Bool("testPassed");
                return CheckTag(CmacSign(key, message), c.Hex("mac"), valid, 16, tag => CmacVerify(key, message, tag));
            });
        }

        [Fact]
        public void CmacChecksItsArguments()
        {
            byte[] key = new byte[16];
            Assert.Throws<ArgumentNullException>(() => Cmac.Aes128CmacSign(null!, key));
            Assert.Throws<ArgumentNullException>(() => Cmac.Aes128CmacSign(key, null!));
            Assert.Throws<ArgumentNullException>(() => Cmac.Aes128CmacVerify(key, key, null!));
            Assert.Equal(CasErrorCode.InvalidKey, Assert.Throws<CasException>(() => Cmac.Aes256CmacSign(key, key)).ErrorCode);
        }

        private static string? CheckTag(byte[] full, byte[] tag, bool valid, int tagLength, Func<byte[], bool> verify)
        {
            if (full.Length != tagLength)
            {
                return $"returned {full.Length} bytes";
            }
            if (full.Take(tag.Length).SequenceEqual(tag) != valid)
            {
                return valid ? "tag mismatched" : "an invalid tag matched";
            }
            return verify(tag) == (valid && tag.Length == tagLength) ? null : "verify gave the wrong answer";
        }

        private static byte[] CmacSign(byte[] key, byte[] message) => key.Length == 16 ? Cmac.Aes128CmacSign(key, message) : Cmac.Aes256CmacSign(key, message);

        private static bool CmacVerify(byte[] key, byte[] message, byte[] tag) => key.Length == 16 ? Cmac.Aes128CmacVerify(key, message, tag) : Cmac.Aes256CmacVerify(key, message, tag);

        private static byte[] Sign(string hash, byte[] key, byte[] message) => hash switch
        {
            "sha384" => Hmac.HmacSha384SignBytes(key, message),
            "sha512" => Hmac.HmacSha512SignBytes(key, message),
            "sha3_256" => Hmac.HmacSha3256SignBytes(key, message),
            "sha3_384" => Hmac.HmacSha3384SignBytes(key, message),
            _ => Hmac.HmacSha3512SignBytes(key, message),
        };

        private static bool Verify(string hash, byte[] key, byte[] message, byte[] tag) => hash switch
        {
            "sha384" => Hmac.HmacSha384VerifyBytes(key, message, tag),
            "sha512" => Hmac.HmacSha512VerifyBytes(key, message, tag),
            "sha3_256" => Hmac.HmacSha3256VerifyBytes(key, message, tag),
            "sha3_384" => Hmac.HmacSha3384VerifyBytes(key, message, tag),
            _ => Hmac.HmacSha3512VerifyBytes(key, message, tag),
        };
    }
}
