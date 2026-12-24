using System.Text.Json;
using CasDotnetSdk.PasswordHashers;
using CasDotnetSdk.PQC;
using CasDotnetSdk.Signatures;
using Xunit;

namespace CasDotnetSdkTests.Tests
{
    /// <summary>
    /// Values produced by release 2.0.2 must keep working after a cas-core-lib bump (#254, #270).
    /// </summary>
    public class ReleaseCompatibilityTests
    {
        private static readonly Dictionary<string, string> Stored = Load();

        private static Dictionary<string, string> Load()
        {
            using Stream stream = typeof(ReleaseCompatibilityTests).Assembly.GetManifestResourceStream("release-2.0.2.json")!;
            return JsonSerializer.Deserialize<Dictionary<string, string>>(stream)!;
        }

        private static byte[] Bytes(string name) => Convert.FromBase64String(Stored[name]);

        [Fact]
        public void Argon2HashStillVerifies()
        {
            Assert.True(new Argon2Wrapper().Verify(Stored["argon2Hash"], Stored["password"]));
        }

        [Fact]
        public void ScryptHashStillVerifies()
        {
            Assert.True(new SCryptWrapper().Verify(Stored["scryptHash"], Stored["password"]));
        }

        [Fact]
        public void Ed25519SignatureStillVerifies()
        {
            Assert.True(new ED25519Wrapper().VerifyWithPublicKeyBytes(
                Bytes("ed25519PublicKey"), Bytes("ed25519Signature"), Bytes("message")));
        }

        [Fact]
        public void SlhDsaKeyPairAndSignatureStillWork()
        {
            SLHDSAWrapper wrapper = new SLHDSAWrapper();
            byte[] message = Bytes("message");
            byte[] verificationKey = Bytes("slhDsaVerificationKey");

            Assert.True(wrapper.Verify(verificationKey, Bytes("slhDsaSignature"), message));
            Assert.True(wrapper.Verify(verificationKey, wrapper.Sign(Bytes("slhDsaSigningKey"), message), message));
        }
    }
}
