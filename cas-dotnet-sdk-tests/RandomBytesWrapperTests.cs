using CasDotnetSdk.Randomness;
using Xunit;

namespace CasDotnetSdkTests.Tests
{
    public class RandomBytesWrapperTests
    {
        private readonly RandomBytesWrapper _wrapper = new RandomBytesWrapper();

        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        [InlineData(32)]
        [InlineData(RandomBytesWrapper.MaxLength)]
        public void ReturnsTheRequestedLength(int length)
        {
            Assert.Equal(length, this._wrapper.GetBytes(length).Length);
        }

        [Fact]
        public void TwoCallsDiffer()
        {
            Assert.NotEqual(this._wrapper.GetBytes(32), this._wrapper.GetBytes(32));
        }

        [Theory]
        [InlineData(-1)]
        [InlineData(int.MinValue)]
        [InlineData(RandomBytesWrapper.MaxLength + 1)]
        public void RejectsLengthsOutsideTheRange(int length)
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => this._wrapper.GetBytes(length));
        }
    }
}
