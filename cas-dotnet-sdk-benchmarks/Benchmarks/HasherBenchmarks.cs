using BenchmarkDotNet.Attributes;
using CasDotnetSdk.Hashers;
using CasDotnetSdk.KDF;
using CasDotnetSdk.Randomness;
using CasDotnetSdk.Sponges;

namespace CasDotnetSdkBenchmarks.Benchmarks
{
    [BenchmarkCategory(Categories.Hashing)]
    public class HasherBenchmarks
    {
        private readonly SHAWrapper _sha3 = new SHAWrapper();
        private readonly SHA2Wrapper _sha2 = new SHA2Wrapper();
        private readonly Blake2Wrapper _blake2 = new Blake2Wrapper();
        private readonly AsconHashWrapper _ascon = new AsconHashWrapper();
        private byte[] _data = Array.Empty<byte>();

        [Params(Payloads.OneKiB, Payloads.OneMiB)]
        public int Size { get; set; }

        [GlobalSetup]
        public void Setup() => _data = Payloads.RandomBytes(Size);

        [Benchmark]
        public byte[] Sha3_256() => _sha3.Hash256(_data);

        [Benchmark]
        public byte[] Sha3_512() => _sha3.Hash512(_data);

        [Benchmark]
        public byte[] Sha256() => _sha2.Hash256(_data);

        [Benchmark]
        public byte[] Sha512() => _sha2.Hash512(_data);

        [Benchmark]
        public byte[] Blake2s_256() => _blake2.Hash256(_data);

        [Benchmark]
        public byte[] Blake2b_512() => _blake2.Hash512(_data);

        [Benchmark]
        public byte[] Sha224() => _sha2.Hash224(_data);

        [Benchmark]
        public byte[] Sha384() => _sha2.Hash384(_data);

        [Benchmark]
        public byte[] Sha512_224() => _sha2.Hash512Truncated224(_data);

        [Benchmark]
        public byte[] Sha512_256() => _sha2.Hash512Truncated256(_data);

        [Benchmark]
        public byte[] Sha3_224() => _sha3.Hash224(_data);

        [Benchmark]
        public byte[] Sha3_384() => _sha3.Hash384(_data);

        [Benchmark]
        public byte[] AsconHash256() => _ascon.Hash256(_data);
    }

    /// <summary>Extendable-output functions with a 32-byte output.</summary>
    [BenchmarkCategory(Categories.Hashing)]
    public class XofBenchmarks
    {
        private readonly XofWrapper _xof = new XofWrapper();
        private readonly byte[] _customization = Payloads.RandomBytes(16, seed: 7);
        private byte[] _data = Array.Empty<byte>();

        [Params(Payloads.OneKiB, Payloads.OneMiB)]
        public int Size { get; set; }

        [GlobalSetup]
        public void Setup() => _data = Payloads.RandomBytes(Size);

        [Benchmark]
        public byte[] Shake128() => _xof.Shake128(_data, 32);

        [Benchmark]
        public byte[] Shake256() => _xof.Shake256(_data, 32);

        [Benchmark]
        public byte[] CShake128() => _xof.CShake128(_data, 32, _customization);

        [Benchmark]
        public byte[] CShake256() => _xof.CShake256(_data, 32, _customization);

        [Benchmark]
        public byte[] TurboShake128() => _xof.TurboShake128(_data, 32);

        [Benchmark]
        public byte[] TurboShake256() => _xof.TurboShake256(_data, 32);

        [Benchmark]
        public byte[] Kt128() => _xof.Kt128(_data, 32, _customization);

        [Benchmark]
        public byte[] Kt256() => _xof.Kt256(_data, 32, _customization);

        [Benchmark]
        public byte[] AsconXof128() => _xof.AsconXof128(_data, 32);

        [Benchmark]
        public byte[] AsconCxof128() => _xof.AsconCxof128(_data, 32, _customization);
    }

    /// <summary>Key derivation from a 32-byte secret, and random bytes.</summary>
    [BenchmarkCategory(Categories.Hashing)]
    public class KdfBenchmarks
    {
        private readonly HkdfWrapper _hkdf = new HkdfWrapper();
        private readonly X963KdfWrapper _x963 = new X963KdfWrapper();
        private readonly RandomBytesWrapper _random = new RandomBytesWrapper();
        private readonly byte[] _secret = Payloads.RandomBytes(32);
        private readonly byte[] _salt = Payloads.RandomBytes(32, seed: 7);
        private readonly byte[] _info = Payloads.RandomBytes(16, seed: 8);

        [Benchmark]
        public byte[] HkdfSha256() => _hkdf.DeriveSha256(_secret, 32, _salt, _info);

        [Benchmark]
        public byte[] HkdfSha384() => _hkdf.DeriveSha384(_secret, 32, _salt, _info);

        [Benchmark]
        public byte[] HkdfSha512() => _hkdf.DeriveSha512(_secret, 32, _salt, _info);

        [Benchmark]
        public byte[] X963Sha256() => _x963.DeriveSha256(_secret, 32, _info);

        [Benchmark]
        public byte[] X963Sha512() => _x963.DeriveSha512(_secret, 32, _info);

        [Benchmark]
        public byte[] RandomBytes32() => _random.GetBytes(32);
    }

    [BenchmarkCategory(Categories.Hashing)]
    public class HmacBenchmarks
    {
        private readonly HmacWrapper _hmac = new HmacWrapper();
        private readonly CmacWrapper _cmac = new CmacWrapper();
        private readonly byte[] _key = Payloads.RandomBytes(32, seed: 7);
        private byte[] _data = Array.Empty<byte>();
        private byte[] _tag = Array.Empty<byte>();

        [Params(Payloads.OneKiB, Payloads.OneMiB)]
        public int Size { get; set; }

        [GlobalSetup]
        public void Setup()
        {
            _data = Payloads.RandomBytes(Size);
            _tag = _hmac.HmacSignBytes(_key, _data);
        }

        [Benchmark]
        public byte[] HmacSha256Sign() => _hmac.HmacSignBytes(_key, _data);

        [Benchmark]
        public bool HmacSha256Verify() => _hmac.HmacVerifyBytes(_key, _data, _tag);

        [Benchmark]
        public byte[] HmacSha384Sign() => _hmac.HmacSha384SignBytes(_key, _data);

        [Benchmark]
        public byte[] HmacSha512Sign() => _hmac.HmacSha512SignBytes(_key, _data);

        [Benchmark]
        public byte[] HmacSha3_256Sign() => _hmac.HmacSha3256SignBytes(_key, _data);

        [Benchmark]
        public byte[] HmacSha3_384Sign() => _hmac.HmacSha3384SignBytes(_key, _data);

        [Benchmark]
        public byte[] HmacSha3_512Sign() => _hmac.HmacSha3512SignBytes(_key, _data);

        [Benchmark]
        public byte[] Aes256CmacSign() => _cmac.Aes256CmacSign(_key, _data);
    }
}
