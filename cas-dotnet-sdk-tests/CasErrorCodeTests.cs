using CasDotnetSdk.Helpers;
using Xunit;

namespace CasDotnetSdkTests.Tests
{
    /// <summary>
    /// The error codes are an ABI contract with cas-core-lib's <c>cas_error_code</c>
    /// (helpers.rs): pin every value, so a reordered or renumbered member fails here.
    /// </summary>
    public class CasErrorCodeTests
    {
        [Theory]
        [InlineData(CasErrorCode.Unknown, -1)]
        [InlineData(CasErrorCode.Success, 0)]
        [InlineData(CasErrorCode.InvalidKey, 1)]
        [InlineData(CasErrorCode.InvalidNonce, 2)]
        [InlineData(CasErrorCode.InvalidSignature, 3)]
        [InlineData(CasErrorCode.InvalidInput, 4)]
        [InlineData(CasErrorCode.InvalidPemKey, 5)]
        [InlineData(CasErrorCode.InvalidParameters, 6)]
        [InlineData(CasErrorCode.EncryptionFailed, 7)]
        [InlineData(CasErrorCode.DecryptionFailed, 8)]
        [InlineData(CasErrorCode.SigningFailed, 9)]
        [InlineData(CasErrorCode.KeyGenerationFailed, 10)]
        [InlineData(CasErrorCode.PasswordHashingFailed, 11)]
        [InlineData(CasErrorCode.CompressionFailed, 12)]
        [InlineData(CasErrorCode.DecompressionLimitExceeded, 13)]
        [InlineData(CasErrorCode.RngFailed, 14)]
        public void ErrorCodesMatchCasCoreLib(CasErrorCode code, int native)
        {
            Assert.Equal(native, (int)code);
        }
    }
}
