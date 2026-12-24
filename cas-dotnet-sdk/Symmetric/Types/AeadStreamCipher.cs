namespace CasDotnetSdk.Symmetric.Types
{
    /// <summary>
    /// A cipher for <see cref="AeadStreamEncryptor"/> and <see cref="AeadStreamDecryptor"/>. All take
    /// a 32-byte key. The numeric values are the native library's and must not change.
    /// </summary>
    public enum AeadStreamCipher : uint
    {
        /// <summary>AES-256-GCM, with a 7-byte header.</summary>
        Aes256Gcm = 0,
        /// <summary>ChaCha20-Poly1305, with a 7-byte header.</summary>
        ChaCha20Poly1305 = 1,
        /// <summary>XChaCha20-Poly1305, with a 19-byte header. Prefer it when one key encrypts many streams.</summary>
        XChaCha20Poly1305 = 2,
    }
}
