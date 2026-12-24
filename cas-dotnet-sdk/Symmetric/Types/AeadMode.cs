namespace CasDotnetSdk.Symmetric.Types
{
    /// <summary>
    /// An authenticated encryption mode for <see cref="AeadWrapper"/>. Every mode has a 16-byte tag.
    /// The numeric values are the native library's and must not change.
    /// </summary>
    public enum AeadMode : uint
    {
        /// <summary>XChaCha20-Poly1305: 32-byte key, 24-byte nonce. Random nonces are safe for any number of messages.</summary>
        XChaCha20Poly1305 = 0,
        /// <summary>XAES-256-GCM (C2SP): 32-byte key, 24-byte nonce. Random nonces are safe for any number of messages.</summary>
        Xaes256Gcm = 1,
        /// <summary>AES-128-SIV (RFC 5297): 32-byte key, 16-byte nonce. Resists nonce misuse.</summary>
        Aes128Siv = 2,
        /// <summary>AES-256-SIV (RFC 5297): 64-byte key, 16-byte nonce. Resists nonce misuse.</summary>
        Aes256Siv = 3,
        /// <summary>AES-128-CCM (NIST SP 800-38C): 16-byte key, 12-byte nonce, messages up to 16 MiB.</summary>
        Aes128Ccm = 4,
        /// <summary>AES-256-CCM (NIST SP 800-38C): 32-byte key, 12-byte nonce, messages up to 16 MiB.</summary>
        Aes256Ccm = 5,
        /// <summary>AES-128-EAX: 16-byte key, 16-byte nonce.</summary>
        Aes128Eax = 6,
        /// <summary>AES-256-EAX: 32-byte key, 16-byte nonce.</summary>
        Aes256Eax = 7,
        /// <summary>AES-128-OCB3 (RFC 7253): 16-byte key, 12-byte nonce.</summary>
        Aes128Ocb3 = 8,
        /// <summary>AES-256-OCB3 (RFC 7253): 32-byte key, 12-byte nonce.</summary>
        Aes256Ocb3 = 9,
    }
}
