using System;

namespace CasDotnetSdk.PasswordHashers.Types
{
    /// <summary>
    /// A key derived by <see cref="Pbkdf2Wrapper"/> with a newly generated salt. Store the
    /// <see cref="Salt"/> as it is, with the iteration count, to derive the same key again. The
    /// <see cref="Key"/> is secret.
    /// </summary>
    public class Pbkdf2Result
    {
        public byte[] Key { get; set; } = Array.Empty<byte>();
        public byte[] Salt { get; set; } = Array.Empty<byte>();
    }
}
