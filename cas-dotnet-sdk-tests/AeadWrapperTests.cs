using System.Text;
using CasDotnetSdk.Helpers;
using CasDotnetSdk.Symmetric;
using CasDotnetSdk.Symmetric.Types;
using Xunit;

namespace CasDotnetSdkTests.Tests
{
    /// <summary>
    /// The extra AEAD modes. <c>Seal</c> picks its own nonce, so the known answers go through
    /// <c>Open</c>, and round trips tie <c>Seal</c> to it.
    /// </summary>
    public class AeadWrapperTests
    {
        private static readonly AeadWrapper Aead = new AeadWrapper();

        public static IEnumerable<object[]> Modes() => Enum.GetValues<AeadMode>().Select(m => new object[] { m });

        // Skipped: nonce and tag lengths other than the mode's, and AES-192 / AES-SIV-384 keys.
        [Theory]
        [InlineData("wycheproof_xchacha20_poly1305.json", 192, false, 306, 9)]
        [InlineData("wycheproof_aes_ccm.json", 96, false, 156, 396)]
        [InlineData("wycheproof_aes_eax.json", 128, false, 130, 110)]
        [InlineData("wycheproof_aead_aes_siv_cmac.json", 128, true, 262, 638)]
        public void OpenMatchesWycheproof(string file, int nonceBits, bool tagFirst, int run, int skipped)
        {
            VectorSuite.Wycheproof(file, run, skipped, (g, t) =>
            {
                AeadMode? mode = (file, g.Number("keySize")) switch
                {
                    ("wycheproof_xchacha20_poly1305.json", 256) => AeadMode.XChaCha20Poly1305,
                    ("wycheproof_aes_ccm.json", 128) => AeadMode.Aes128Ccm,
                    ("wycheproof_aes_ccm.json", 256) => AeadMode.Aes256Ccm,
                    ("wycheproof_aes_eax.json", 128) => AeadMode.Aes128Eax,
                    ("wycheproof_aes_eax.json", 256) => AeadMode.Aes256Eax,
                    ("wycheproof_aead_aes_siv_cmac.json", 256) => AeadMode.Aes128Siv,
                    ("wycheproof_aead_aes_siv_cmac.json", 512) => AeadMode.Aes256Siv,
                    _ => null,
                };
                if (mode == null || g.Number("ivSize") != nonceBits || g.Number("tagSize") != 128)
                {
                    return VectorSuite.Skip;
                }

                byte[] nonce = t.Hex("iv");
                byte[] sealedMessage = tagFirst
                    ? nonce.Concat(t.Hex("tag")).Concat(t.Hex("ct")).ToArray()
                    : nonce.Concat(t.Hex("ct")).Concat(t.Hex("tag")).ToArray();
                if (t.Text("result") == "valid")
                {
                    return Aead.Open(mode.Value, t.Hex("key"), sealedMessage, t.Hex("aad")).SequenceEqual(t.Hex("msg")) ? null : "mismatched";
                }
                return VectorSuite.Accepts(() => Aead.Open(mode.Value, t.Hex("key"), sealedMessage, t.Hex("aad")).Length >= 0) ? "an invalid message was accepted" : null;
            });
        }

        // C2SP XAES-256-GCM test vectors.
        [Theory]
        [InlineData(0x01, "", "CE546EF63C9CC60765923609B33A9A1974E96E52DAF2FCF7075E2271")]
        [InlineData(0x03, "c2sp.org/XAES-256-GCM", "986EC1832593DF5443A179437FD083BF3FDB41ABD740A21F71EB769D")]
        public void OpenMatchesXaesVectors(byte keyByte, string aad, string ciphertext)
        {
            byte[] sealedMessage = Encoding.ASCII.GetBytes("ABCDEFGHIJKLMNOPQRSTUVWX").Concat(Convert.FromHexString(ciphertext)).ToArray();
            byte[] plaintext = Aead.Open(AeadMode.Xaes256Gcm, Enumerable.Repeat(keyByte, 32).ToArray(), sealedMessage, Encoding.ASCII.GetBytes(aad));
            Assert.Equal("XAES-256-GCM", Encoding.ASCII.GetString(plaintext));
        }

        // RFC 7253 appendix A, AES-128 with a 128-bit tag.
        [Theory]
        [InlineData("BBAA99887766554433221100", "", "", "785407BFFFC8AD9EDCC5520AC9111EE6")]
        [InlineData("BBAA99887766554433221101", "0001020304050607", "0001020304050607", "6820B3657B6F615A5725BDA0D3B4EB3A257C9AF1F8F03009")]
        public void OpenMatchesRfc7253(string nonce, string aad, string plaintext, string ciphertext)
        {
            byte[] key = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
            Assert.Equal(plaintext, Convert.ToHexString(Aead.Open(AeadMode.Aes128Ocb3, key, Convert.FromHexString(nonce + ciphertext), Convert.FromHexString(aad))));
        }

        [Theory]
        [MemberData(nameof(Modes))]
        public void SealAndOpen(AeadMode mode)
        {
            int keyLength = mode switch
            {
                AeadMode.Aes128Ccm or AeadMode.Aes128Eax or AeadMode.Aes128Ocb3 => 16,
                AeadMode.Aes256Siv => 64,
                _ => 32,
            };
            int nonceLength = mode switch
            {
                AeadMode.XChaCha20Poly1305 or AeadMode.Xaes256Gcm => 24,
                AeadMode.Aes128Ccm or AeadMode.Aes256Ccm or AeadMode.Aes128Ocb3 or AeadMode.Aes256Ocb3 => 12,
                _ => 16,
            };
            byte[] key = Aead.GenerateKey(mode);
            Assert.Equal(keyLength, key.Length);
            Assert.NotEqual(key, Aead.GenerateKey(mode));

            byte[] aad = Encoding.UTF8.GetBytes("record-42");
            foreach (byte[] plaintext in new[] { Array.Empty<byte>(), Encoding.UTF8.GetBytes("Hello World"), new byte[1000] })
            {
                byte[] sealedMessage = Aead.Seal(mode, key, plaintext, aad);
                Assert.Equal(nonceLength + plaintext.Length + 16, sealedMessage.Length);
                Assert.Equal(plaintext, Aead.Open(mode, key, sealedMessage, aad));
                Assert.NotEqual(sealedMessage, Aead.Seal(mode, key, plaintext, aad));

                AssertRefused(CasErrorCode.DecryptionFailed, () => Aead.Open(mode, key, sealedMessage));
                AssertRefused(CasErrorCode.DecryptionFailed, () => Aead.Open(mode, Aead.GenerateKey(mode), sealedMessage, aad));
                sealedMessage[^1] ^= 1;
                AssertRefused(CasErrorCode.DecryptionFailed, () => Aead.Open(mode, key, sealedMessage, aad));
            }
            Assert.Equal(aad, Aead.Open(mode, key, Aead.Seal(mode, key, aad, null), Array.Empty<byte>()));
            AssertRefused(CasErrorCode.InvalidInput, () => Aead.Open(mode, key, new byte[nonceLength + 15]));
            AssertRefused(CasErrorCode.InvalidKey, () => Aead.Seal(mode, new byte[keyLength - 1], aad));
        }

        [Fact]
        public void ChecksItsArguments()
        {
            byte[] key = Aead.GenerateKey(AeadMode.Aes256Eax);
            Assert.Throws<ArgumentOutOfRangeException>(() => Aead.GenerateKey((AeadMode)10));
            Assert.Throws<ArgumentOutOfRangeException>(() => Aead.Seal((AeadMode)10, key, key));
            Assert.Throws<ArgumentOutOfRangeException>(() => Aead.Open((AeadMode)10, key, key));
            Assert.Throws<ArgumentNullException>(() => Aead.Seal(AeadMode.Aes256Eax, null!, key));
            Assert.Throws<ArgumentNullException>(() => Aead.Seal(AeadMode.Aes256Eax, key, null!));
            Assert.Throws<ArgumentNullException>(() => Aead.Open(AeadMode.Aes256Eax, key, null!));
        }

        private static void AssertRefused(CasErrorCode expected, Action call)
        {
            Assert.Equal(expected, Assert.Throws<CasException>(call).ErrorCode);
        }
    }
}
