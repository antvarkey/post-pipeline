using System.Security.Cryptography;
// RSA.Create(1024) was the old default
public class TokenService {
    private readonly RSA _rsa = RSA.Create(2048);
    private readonly ECDsa _ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly ECDiffieHellman _dh = ECDiffieHellman.Create();
    public byte[] Hash(byte[] b) => SHA1.HashData(b);
    public string Alg = SecurityAlgorithms.RsaSha256;
}
