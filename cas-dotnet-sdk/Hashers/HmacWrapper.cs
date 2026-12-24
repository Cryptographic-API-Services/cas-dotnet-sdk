using CasCoreLib;
using CasDotnetSdk.Helpers;
using System;

namespace CasDotnetSdk.Hashers
{
    public unsafe class HmacWrapper 
    {
        /// <summary>
        /// A wrapper class for the HMAC hashing algorithm.
        /// </summary>
        public HmacWrapper()
        {
        }

        /// <summary>
        /// Signs a message with HMAC-SHA-256, returning the 32-byte tag.
        /// </summary>
        public byte[] HmacSignBytes(byte[] key, byte[] message)
        {
            if (key == null || key.Length == 0)
            {
                throw new Exception("You must provide a key to sign with HMAC");
            }
            if (message == null || message.Length == 0)
            {
                throw new Exception("You must provide a message to sign with HMAC");
            }

            fixed (byte* keyPtr = NativePin.Of(key))
            fixed (byte* messagePtr = NativePin.Of(message))
            {
                HmacSignByteResult signed = NativeMethods.hmac_sign_bytes(keyPtr, (nuint)key.Length, messagePtr, (nuint)message.Length);
                CasErrorHandler.ThrowIfError(signed.error_code, "HMAC sign");
                return NativeByteBuffer.CopyAndFree(signed.result_bytes_ptr, signed.length);
            }
        }

        /// <summary>
        /// Verifies an HMAC-SHA-256 tag.
        /// </summary>
        public bool HmacVerifyBytes(byte[] key, byte[] message, byte[] signature)
        {
            if (key == null || key.Length == 0)
            {
                throw new Exception("You must provide a key to verify with HMAC");
            }
            if (message == null || message.Length == 0)
            {
                throw new Exception("You must provide a message to verify with HMAC");
            }
            if (signature == null || signature.Length == 0)
            {
                throw new Exception("You must provide a signature to verify with HMAC");
            }

            fixed (byte* keyPtr = NativePin.Of(key))
            fixed (byte* messagePtr = NativePin.Of(message))
            fixed (byte* signaturePtr = NativePin.Of(signature))
            {
                CasVerifyResult result = NativeMethods.hmac_verify_bytes(keyPtr, (nuint)key.Length, messagePtr, (nuint)message.Length, signaturePtr, (nuint)signature.Length);
                CasErrorHandler.ThrowIfError(result.error_code, "HMAC verify");
                return result.is_valid;
            }
        }

        private delegate HmacSignByteResult SignFn(byte* key, nuint keyLength, byte* message, nuint messageLength);
        private delegate CasVerifyResult VerifyFn(byte* key, nuint keyLength, byte* message, nuint messageLength, byte* signature, nuint signatureLength);

        private static byte[] Sign(byte[] key, byte[] message, SignFn native)
        {
            CheckKeyAndMessage(key, message);

            fixed (byte* keyPtr = NativePin.Of(key))
            fixed (byte* messagePtr = NativePin.Of(message))
            {
                HmacSignByteResult signed = native(keyPtr, (nuint)key.Length, messagePtr, (nuint)message.Length);
                CasErrorHandler.ThrowIfError(signed.error_code, "HMAC sign");
                return NativeByteBuffer.CopyAndFree(signed.result_bytes_ptr, signed.length);
            }
        }

        private static bool Verify(byte[] key, byte[] message, byte[] signature, VerifyFn native)
        {
            CheckKeyAndMessage(key, message);
            ArgumentNullException.ThrowIfNull(signature);

            fixed (byte* keyPtr = NativePin.Of(key))
            fixed (byte* messagePtr = NativePin.Of(message))
            fixed (byte* signaturePtr = NativePin.Of(signature))
            {
                // The native comparison is constant-time.
                CasVerifyResult result = native(keyPtr, (nuint)key.Length, messagePtr, (nuint)message.Length, signaturePtr, (nuint)signature.Length);
                CasErrorHandler.ThrowIfError(result.error_code, "HMAC verify");
                return result.is_valid;
            }
        }

        private static void CheckKeyAndMessage(byte[] key, byte[] message)
        {
            ArgumentNullException.ThrowIfNull(key);
            ArgumentNullException.ThrowIfNull(message);
            if (key.Length == 0)
            {
                throw new ArgumentException("The HMAC key must not be empty.", nameof(key));
            }
        }

        /// <summary>
        /// Signs a message with HMAC-SHA-384, returning the 48-byte tag.
        /// </summary>
        /// <param name="key">The secret key. Must not be empty; use at least 48 random bytes.</param>
        /// <param name="message">The message to authenticate. May be empty.</param>
        public byte[] HmacSha384SignBytes(byte[] key, byte[] message)
        {
            return Sign(key, message, NativeMethods.hmac_sha384_sign);
        }

        /// <summary>
        /// Verifies an HMAC-SHA-384 tag in constant time.
        /// </summary>
        /// <param name="key">The secret key the tag was made with.</param>
        /// <param name="message">The message the tag is expected to cover. May be empty.</param>
        /// <param name="signature">The 48-byte tag to check.</param>
        public bool HmacSha384VerifyBytes(byte[] key, byte[] message, byte[] signature)
        {
            return Verify(key, message, signature, NativeMethods.hmac_sha384_verify);
        }

        /// <summary>
        /// Signs a message with HMAC-SHA-512, returning the 64-byte tag.
        /// </summary>
        /// <param name="key">The secret key. Must not be empty; use at least 64 random bytes.</param>
        /// <param name="message">The message to authenticate. May be empty.</param>
        public byte[] HmacSha512SignBytes(byte[] key, byte[] message)
        {
            return Sign(key, message, NativeMethods.hmac_sha512_sign);
        }

        /// <summary>
        /// Verifies an HMAC-SHA-512 tag in constant time.
        /// </summary>
        /// <param name="key">The secret key the tag was made with.</param>
        /// <param name="message">The message the tag is expected to cover. May be empty.</param>
        /// <param name="signature">The 64-byte tag to check.</param>
        public bool HmacSha512VerifyBytes(byte[] key, byte[] message, byte[] signature)
        {
            return Verify(key, message, signature, NativeMethods.hmac_sha512_verify);
        }

        /// <summary>
        /// Signs a message with HMAC-SHA3-256, returning the 32-byte tag.
        /// </summary>
        /// <param name="key">The secret key. Must not be empty; use at least 32 random bytes.</param>
        /// <param name="message">The message to authenticate. May be empty.</param>
        public byte[] HmacSha3256SignBytes(byte[] key, byte[] message)
        {
            return Sign(key, message, NativeMethods.hmac_sha3_256_sign);
        }

        /// <summary>
        /// Verifies an HMAC-SHA3-256 tag in constant time.
        /// </summary>
        /// <param name="key">The secret key the tag was made with.</param>
        /// <param name="message">The message the tag is expected to cover. May be empty.</param>
        /// <param name="signature">The 32-byte tag to check.</param>
        public bool HmacSha3256VerifyBytes(byte[] key, byte[] message, byte[] signature)
        {
            return Verify(key, message, signature, NativeMethods.hmac_sha3_256_verify);
        }

        /// <summary>
        /// Signs a message with HMAC-SHA3-384, returning the 48-byte tag.
        /// </summary>
        /// <param name="key">The secret key. Must not be empty; use at least 48 random bytes.</param>
        /// <param name="message">The message to authenticate. May be empty.</param>
        public byte[] HmacSha3384SignBytes(byte[] key, byte[] message)
        {
            return Sign(key, message, NativeMethods.hmac_sha3_384_sign);
        }

        /// <summary>
        /// Verifies an HMAC-SHA3-384 tag in constant time.
        /// </summary>
        /// <param name="key">The secret key the tag was made with.</param>
        /// <param name="message">The message the tag is expected to cover. May be empty.</param>
        /// <param name="signature">The 48-byte tag to check.</param>
        public bool HmacSha3384VerifyBytes(byte[] key, byte[] message, byte[] signature)
        {
            return Verify(key, message, signature, NativeMethods.hmac_sha3_384_verify);
        }

        /// <summary>
        /// Signs a message with HMAC-SHA3-512, returning the 64-byte tag.
        /// </summary>
        /// <param name="key">The secret key. Must not be empty; use at least 64 random bytes.</param>
        /// <param name="message">The message to authenticate. May be empty.</param>
        public byte[] HmacSha3512SignBytes(byte[] key, byte[] message)
        {
            return Sign(key, message, NativeMethods.hmac_sha3_512_sign);
        }

        /// <summary>
        /// Verifies an HMAC-SHA3-512 tag in constant time.
        /// </summary>
        /// <param name="key">The secret key the tag was made with.</param>
        /// <param name="message">The message the tag is expected to cover. May be empty.</param>
        /// <param name="signature">The 64-byte tag to check.</param>
        public bool HmacSha3512VerifyBytes(byte[] key, byte[] message, byte[] signature)
        {
            return Verify(key, message, signature, NativeMethods.hmac_sha3_512_verify);
        }
    }
}
