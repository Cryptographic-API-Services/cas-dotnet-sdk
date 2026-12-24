using CasDotnetSdk.Helpers;
using CasDotnetSdk.PasswordHashers;
using Xunit;

namespace CasDotnetSdkTests.Tests
{
    public class YescryptWrapperTests
    {
        private const string Password = "correct horse battery staple";
        private static readonly YescryptWrapper Wrapper = new YescryptWrapper();

        // From TESTS-OK in the yescrypt reference implementation (openwall/yescrypt).
        [Theory]
        [InlineData("$y$jD5.7$LdJMENpBABJJ3hIHjB1Bi.$HboGM6qPrsK.StKYGt6KErmUYtioHreJd98oIugoNB6")]
        [InlineData("$y$jC4$LdJMENpBABJJ3hIHjB1B$jVg4HoqqpbmQv/NCpin.QCMagJ8o4QX7lXdzvVV0xFC")]
        public void VerifiesReferenceHashes(string hash)
        {
            Assert.True(Wrapper.Verify(hash, "pleaseletmein"));
            Assert.False(Wrapper.Verify(hash, "pleaseletmeout"));
        }

        [Fact]
        public void HashAndVerify()
        {
            string hash = Wrapper.HashPassword(Password);
            // j9T encodes the defaults: N = 4096, r = 32, p = 1.
            Assert.StartsWith("$y$j9T$", hash);
            Assert.NotEqual(hash, Wrapper.HashPassword(Password));
            Assert.True(Wrapper.Verify(hash, Password));
            Assert.False(Wrapper.Verify(hash, Password + "!"));
            Assert.False(Wrapper.Verify(hash, Password + "\0"));
            Assert.StartsWith("$y$j9T$", Wrapper.HashPasswordWithParameters(Password));
        }

        [Theory]
        [InlineData(YescryptWrapper.MinCpuCost, YescryptWrapper.MinBlockSize, YescryptWrapper.MinParallelism)]
        [InlineData(YescryptWrapper.MinCpuCost, 8, YescryptWrapper.MaxParallelism)]
        [InlineData(13, YescryptWrapper.MaxBlockSize, 2)]
        public void HashWithParametersAndVerify(int cpuCost, int blockSize, int parallelism)
        {
            string hash = Wrapper.HashPasswordWithParameters(Password, cpuCost, blockSize, parallelism);
            Assert.True(Wrapper.Verify(hash, Password));
            Assert.False(Wrapper.Verify(hash, "wrong"));
        }

        [Theory]
        [InlineData(9, 32, 1)]
        [InlineData(21, 32, 1)]
        [InlineData(268, 32, 1)]
        [InlineData(12, 0, 1)]
        [InlineData(12, 33, 1)]
        [InlineData(12, 32, 0)]
        [InlineData(12, 32, 17)]
        [InlineData(-1, -1, -1)]
        public void RejectsParametersOutsideTheirRange(int cpuCost, int blockSize, int parallelism)
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => Wrapper.HashPasswordWithParameters(Password, cpuCost, blockSize, parallelism));
        }

        [Fact]
        public void ChecksItsArguments()
        {
            Assert.Throws<ArgumentNullException>(() => Wrapper.HashPassword(null!));
            Assert.Throws<ArgumentException>(() => Wrapper.HashPassword(string.Empty));
            Assert.Throws<ArgumentException>(() => Wrapper.HashPassword("\uD800"));
            Assert.Throws<ArgumentNullException>(() => Wrapper.Verify(null!, Password));
            Assert.Throws<ArgumentException>(() => Wrapper.Verify(string.Empty, Password));
            Assert.Equal(CasErrorCode.PasswordHashingFailed, Assert.Throws<CasException>(() => Wrapper.Verify("not a hash", Password)).ErrorCode);
        }

        [Fact]
        public void TheFactoryReturnsIt()
        {
            Assert.IsType<YescryptWrapper>(PasswordHasherFactory.Get(PasswordHasherType.Yescrypt));
        }
    }
}
