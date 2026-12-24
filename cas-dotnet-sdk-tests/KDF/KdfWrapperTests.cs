using CasDotnetSdk.Helpers;
using CasDotnetSdk.KDF;
using Xunit;

namespace CasDotnetSdkTests.Tests
{
    /// <summary>
    /// HKDF against Project Wycheproof (including the RFC 5869 vectors) and X9.63 against NIST ACVP.
    /// </summary>
    public class KdfWrapperTests
    {
        private static readonly HkdfWrapper Hkdf = new HkdfWrapper();
        private static readonly X963KdfWrapper X963 = new X963KdfWrapper();

        [Theory]
        [InlineData(256, 86)]
        [InlineData(384, 83)]
        [InlineData(512, 83)]
        public void HkdfMatchesWycheproof(int bits, int vectors)
        {
            VectorSuite.Wycheproof($"wycheproof_hkdf_sha{bits}.json", vectors, 0, (_, t) =>
            {
                byte[] ikm = t.Hex("ikm");
                byte[] salt = t.Hex("salt");
                byte[] info = t.Hex("info");
                int size = t.Number("size");
                if (t.Text("result") == "invalid")
                {
                    // The invalid vectors ask for more than 255 hash blocks.
                    var ex = Assert.Throws<CasException>(() => Derive(bits, ikm, size, salt, info));
                    Assert.Equal(CasErrorCode.InvalidParameters, ex.ErrorCode);
                    return null;
                }
                byte[] expected = t.Hex("okm");
                if (!Derive(bits, ikm, size, salt, info).SequenceEqual(expected))
                {
                    return "derive mismatched";
                }
                return Expand(bits, Extract(bits, ikm, salt), size, info).SequenceEqual(expected) ? null : "extract then expand mismatched";
            });
        }

        [Theory]
        [InlineData(256, 32)]
        [InlineData(384, 48)]
        [InlineData(512, 64)]
        public void HkdfChecksItsArguments(int bits, int hashLength)
        {
            byte[] ikm = { 1, 2, 3 };
            Assert.Equal(hashLength, Extract(bits, ikm, null).Length);
            Assert.Equal(Extract(bits, ikm, null), Extract(bits, ikm, Array.Empty<byte>()));
            Assert.Equal(Derive(bits, ikm, 32, null, null), Derive(bits, ikm, 32, Array.Empty<byte>(), Array.Empty<byte>()));
            Assert.Equal(255 * hashLength, Derive(bits, ikm, 255 * hashLength, null, null).Length);

            Assert.Throws<ArgumentNullException>(() => Extract(bits, null!, null));
            Assert.Throws<ArgumentNullException>(() => Expand(bits, null!, 32, null));
            Assert.Throws<ArgumentNullException>(() => Derive(bits, null!, 32, null, null));
            Assert.Throws<ArgumentOutOfRangeException>(() => Derive(bits, ikm, 0, null, null));
            Assert.Throws<ArgumentOutOfRangeException>(() => Expand(bits, new byte[hashLength], -1, null));
            Assert.Equal(CasErrorCode.InvalidKey, Assert.Throws<CasException>(() => Expand(bits, new byte[hashLength - 1], 32, null)).ErrorCode);
        }

        // Only the SHA-256 and SHA-512 groups run; the SDK has no other X9.63 hash.
        [Fact]
        public void X963MatchesNist()
        {
            VectorSuite.Acvp("kdf-components-ansix9.63-1.0", "kdf-components", "ansix9.63", 240, 720, c =>
            {
                string hash = c.String("hashAlg");
                if (hash != "SHA2-256" && hash != "SHA2-512")
                {
                    return VectorSuite.Skip;
                }
                byte[] expected = c.Hex("keyData");
                byte[] actual = hash == "SHA2-256"
                    ? X963.DeriveSha256(c.Hex("z"), expected.Length, c.Hex("sharedInfo"))
                    : X963.DeriveSha512(c.Hex("z"), expected.Length, c.Hex("sharedInfo"));
                return actual.SequenceEqual(expected) ? null : "mismatched";
            });
        }

        [Fact]
        public void X963ChecksItsArguments()
        {
            byte[] secret = { 1, 2, 3 };
            Assert.Equal(X963.DeriveSha256(secret, 32), X963.DeriveSha256(secret, 32, Array.Empty<byte>()));
            Assert.Throws<ArgumentNullException>(() => X963.DeriveSha256(null!, 32));
            Assert.Throws<ArgumentOutOfRangeException>(() => X963.DeriveSha512(secret, 0));
            Assert.Equal(CasErrorCode.InvalidKey, Assert.Throws<CasException>(() => X963.DeriveSha256(Array.Empty<byte>(), 32)).ErrorCode);
            Assert.Equal(CasErrorCode.InvalidParameters, Assert.Throws<CasException>(() => X963.DeriveSha256(secret, 255 * 32 + 1)).ErrorCode);
        }

        private static byte[] Extract(int bits, byte[] ikm, byte[]? salt) => bits switch
        {
            256 => Hkdf.ExtractSha256(ikm, salt),
            384 => Hkdf.ExtractSha384(ikm, salt),
            _ => Hkdf.ExtractSha512(ikm, salt),
        };

        private static byte[] Expand(int bits, byte[] prk, int length, byte[]? info) => bits switch
        {
            256 => Hkdf.ExpandSha256(prk, length, info),
            384 => Hkdf.ExpandSha384(prk, length, info),
            _ => Hkdf.ExpandSha512(prk, length, info),
        };

        private static byte[] Derive(int bits, byte[] ikm, int length, byte[]? salt, byte[]? info) => bits switch
        {
            256 => Hkdf.DeriveSha256(ikm, length, salt, info),
            384 => Hkdf.DeriveSha384(ikm, length, salt, info),
            _ => Hkdf.DeriveSha512(ikm, length, salt, info),
        };
    }
}
