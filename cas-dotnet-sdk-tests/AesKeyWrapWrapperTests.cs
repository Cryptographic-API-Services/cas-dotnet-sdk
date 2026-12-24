using CasDotnetSdk.Helpers;
using CasDotnetSdk.Symmetric;
using Xunit;

namespace CasDotnetSdkTests.Tests
{
    /// <summary>
    /// AES-KW and AES-KWP against Wycheproof and NIST ACVP. AES-192 KEKs are skipped: the SDK has
    /// none. NIST's "inverse" groups wrap with the AES inverse cipher, which the SDK doesn't offer.
    /// </summary>
    public class AesKeyWrapWrapperTests
    {
        private static readonly AesKeyWrapWrapper Wrapper = new AesKeyWrapWrapper();

        [Theory]
        [InlineData("wycheproof_aes_wrap.json", false, 110, 55)]
        [InlineData("wycheproof_aes_kwp.json", true, 169, 85)]
        public void MatchesWycheproof(string file, bool padded, int run, int skipped)
        {
            VectorSuite.Wycheproof(file, run, skipped, (g, t) =>
            {
                byte[] kek = t.Hex("key");
                byte[] key = t.Hex("msg");
                byte[] wrapped = t.Hex("ct");
                if (g.Number("keySize") == 192)
                {
                    return VectorSuite.Skip;
                }
                if (t.Text("result") == "valid")
                {
                    return Wrap(padded, kek, key).SequenceEqual(wrapped) && Unwrap(padded, kek, wrapped).SequenceEqual(key) ? null : "mismatched";
                }
                // "acceptable" here is an 8-byte key, which RFC 3394 doesn't allow: refused too.
                return VectorSuite.Accepts(() => Unwrap(padded, kek, wrapped).Length >= 0) ? "an invalid wrapped key was accepted" : null;
            });
        }

        [Theory]
        [InlineData("KW", false)]
        [InlineData("KWP", true)]
        public void MatchesNist(string mode, bool padded)
        {
            VectorSuite.Acvp($"ACVP-AES-{mode}-1.0", $"ACVP-AES-{mode}", null, 2400, 4800, c =>
            {
                if (c.Int("keyLen") == 192 || c.String("kwCipher") != "cipher")
                {
                    return VectorSuite.Skip;
                }
                byte[] kek = c.Hex("key");
                byte[] wrapped = c.Hex("ct");
                if (!c.Bool("testPassed"))
                {
                    return VectorSuite.Accepts(() => Unwrap(padded, kek, wrapped).Length >= 0) ? "an invalid wrapped key was accepted" : null;
                }
                byte[] key = c.Hex("pt");
                return Wrap(padded, kek, key).SequenceEqual(wrapped) && Unwrap(padded, kek, wrapped).SequenceEqual(key) ? null : "mismatched";
            });
        }

        [Fact]
        public void ReportsWhatWentWrong()
        {
            byte[] kek = new byte[32];
            byte[] wrapped = Wrapper.Aes256Wrap(kek, new byte[32]);
            Assert.Equal(40, wrapped.Length);
            wrapped[0] ^= 1;
            Assert.Equal(CasErrorCode.DecryptionFailed, Assert.Throws<CasException>(() => Wrapper.Aes256Unwrap(kek, wrapped)).ErrorCode);
            Assert.Equal(CasErrorCode.InvalidKey, Assert.Throws<CasException>(() => Wrapper.Aes128Wrap(kek, new byte[32])).ErrorCode);
            Assert.Equal(CasErrorCode.InvalidInput, Assert.Throws<CasException>(() => Wrapper.Aes256Wrap(kek, new byte[17])).ErrorCode);
            Assert.Equal(24, Wrapper.Aes256UnwrapWithPadding(kek, Wrapper.Aes256WrapWithPadding(kek, new byte[24])).Length);
            Assert.Throws<ArgumentNullException>(() => Wrapper.Aes256Wrap(null!, kek));
            Assert.Throws<ArgumentNullException>(() => Wrapper.Aes256Unwrap(kek, null!));
        }

        private static byte[] Wrap(bool padded, byte[] kek, byte[] key) => (kek.Length, padded) switch
        {
            (16, false) => Wrapper.Aes128Wrap(kek, key),
            (16, true) => Wrapper.Aes128WrapWithPadding(kek, key),
            (_, false) => Wrapper.Aes256Wrap(kek, key),
            _ => Wrapper.Aes256WrapWithPadding(kek, key),
        };

        private static byte[] Unwrap(bool padded, byte[] kek, byte[] wrapped) => (kek.Length, padded) switch
        {
            (16, false) => Wrapper.Aes128Unwrap(kek, wrapped),
            (16, true) => Wrapper.Aes128UnwrapWithPadding(kek, wrapped),
            (_, false) => Wrapper.Aes256Unwrap(kek, wrapped),
            _ => Wrapper.Aes256UnwrapWithPadding(kek, wrapped),
        };
    }
}
