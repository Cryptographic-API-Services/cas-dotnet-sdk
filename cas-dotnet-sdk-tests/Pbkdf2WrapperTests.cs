using System.Security.Cryptography;
using System.Text;
using CasDotnetSdk.PasswordHashers;
using CasDotnetSdk.PasswordHashers.Types;
using Xunit;

namespace CasDotnetSdkTests.Tests
{
    public class Pbkdf2WrapperTests
    {
        private const string Password = "pässword\0with a NUL";
        private const int Iterations = Pbkdf2Wrapper.MinIterations;
        private static readonly Pbkdf2Wrapper Wrapper = new Pbkdf2Wrapper();
        private static readonly byte[] Salt = Encoding.ASCII.GetBytes("sixteen byte salt");

        // The published PBKDF2 vectors use far fewer iterations than cas-lib allows, so .NET's own
        // implementation is the reference.
        [Theory]
        [InlineData("SHA256", 32)]
        [InlineData("SHA384", 48)]
        [InlineData("SHA512", 100)]
        public void MatchesDotnet(string hash, int keyLength)
        {
            byte[] expected = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(Password), Salt, Iterations + 1, new HashAlgorithmName(hash), keyLength);
            Assert.Equal(expected, Derive(hash, Password, Iterations + 1, keyLength, Salt));
        }

        // PBKDF2-HMAC-SHA3-256 worked out from its definition, since .NET 6 has no SHA-3: the key is
        // one block, the XOR of a chain of HMACs.
        [Fact]
        public void Sha3MatchesTheDefinition()
        {
            var hmac = new CasDotnetSdk.Hashers.HmacWrapper();
            byte[] password = Encoding.UTF8.GetBytes(Password);
            byte[] block = hmac.HmacSha3256SignBytes(password, Salt.Concat(new byte[] { 0, 0, 0, 1 }).ToArray());
            byte[] expected = (byte[])block.Clone();
            for (int i = 1; i < Iterations; i++)
            {
                block = hmac.HmacSha3256SignBytes(password, block);
                for (int j = 0; j < expected.Length; j++)
                {
                    expected[j] ^= block[j];
                }
            }
            Assert.Equal(expected, Wrapper.Derive(Password, Iterations, Salt));
        }

        [Fact]
        public void TheReturnedSaltDerivesTheSameKey()
        {
            Pbkdf2Result sha3 = Wrapper.Derive(Password);
            Assert.Equal(32, sha3.Key.Length);
            Assert.Equal(sha3.Key, Wrapper.Derive(Password, Iterations, sha3.Salt));

            Pbkdf2Result sha256 = Wrapper.DeriveSha256(Password, keyLength: 64);
            Assert.Equal((64, 16), (sha256.Key.Length, sha256.Salt.Length));
            Assert.Equal(sha256.Key, Wrapper.DeriveSha256(Password, Iterations, 64, sha256.Salt));

            Pbkdf2Result sha384 = Wrapper.DeriveSha384(Password);
            Assert.Equal(sha384.Key, Wrapper.DeriveSha384(Password, Iterations, 32, sha384.Salt));

            Pbkdf2Result sha512 = Wrapper.DeriveSha512(Password);
            Assert.Equal(sha512.Key, Wrapper.DeriveSha512(Password, Iterations, 32, sha512.Salt));
            Assert.NotEqual(sha512.Key, sha384.Key);
        }

        [Fact]
        public void ChecksItsArguments()
        {
            Assert.Throws<ArgumentNullException>(() => Wrapper.Derive(null!));
            Assert.Throws<ArgumentException>(() => Wrapper.DeriveSha256(string.Empty));
            Assert.Throws<ArgumentOutOfRangeException>(() => Wrapper.Derive(Password, Iterations - 1));
            Assert.Throws<ArgumentOutOfRangeException>(() => Wrapper.DeriveSha256(Password, -1));
            Assert.Throws<ArgumentOutOfRangeException>(() => Wrapper.DeriveSha384(Password, Iterations, 0));
            Assert.Throws<ArgumentOutOfRangeException>(() => Wrapper.DeriveSha512(Password, Iterations, Pbkdf2Wrapper.MaxKeyLength + 1, Salt));
            Assert.Throws<ArgumentNullException>(() => Wrapper.Derive(Password, Iterations, null!));
            Assert.Throws<ArgumentException>(() => Wrapper.DeriveSha256(Password, Iterations, 32, new byte[Pbkdf2Wrapper.MinSaltLength - 1]));
        }

        private static byte[] Derive(string hash, string password, int iterations, int keyLength, byte[] salt) => hash switch
        {
            "SHA256" => Wrapper.DeriveSha256(password, iterations, keyLength, salt),
            "SHA384" => Wrapper.DeriveSha384(password, iterations, keyLength, salt),
            _ => Wrapper.DeriveSha512(password, iterations, keyLength, salt),
        };
    }
}
