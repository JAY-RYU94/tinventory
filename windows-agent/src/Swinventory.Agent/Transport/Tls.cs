using System.Buffers.Binary;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Swinventory.Agent.Transport;

/// <summary>서버 인증서 검증. CA 파일을 주면 그 CA 만 믿고 시스템 저장소는 쓰지 않는다.</summary>
internal sealed class ServerTrust
{
    private readonly X509RevocationMode _revocation;
    private readonly X509ChainPolicy? _private;

    public ServerTrust(string? caFile, bool checkRevocation)
    {
        _revocation = checkRevocation ? X509RevocationMode.Online : X509RevocationMode.NoCheck;
        if (caFile is null) return;
        _private = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust, RevocationMode = _revocation };
        try { _private.CustomTrustStore.ImportFromPemFile(caFile); }
        catch (Exception ex) when (PemProblem(ex)) { throw new ConfigException($"ca_file 을 읽지 못했습니다({caFile}): {ex.Message}"); }
        if (_private.CustomTrustStore.Count == 0)
            throw new ConfigException($"ca_file 에 인증서가 없습니다({caFile}). '-----BEGIN CERTIFICATE-----' 로 시작하는 PEM 파일이어야 합니다.");
    }

    /// <summary>마지막 요청에서 인증서를 거부한 이유. .NET 의 예외 문구는 이유를 알려 주지 않는다.</summary>
    public string? Problem { get; set; }

    internal static bool PemProblem(Exception ex) => ex is IOException or UnauthorizedAccessException or CryptographicException or ArgumentException;

    public SslClientAuthenticationOptions Options() => new()
    {
        CertificateChainPolicy = _private,
        CertificateRevocationCheckMode = _revocation,
        RemoteCertificateValidationCallback = (_, certificate, chain, errors) =>
        {
            Problem = errors == SslPolicyErrors.None ? null : Describe(certificate as X509Certificate2, chain, errors);
            return Problem is null;
        },
    };

    private string Describe(X509Certificate2? certificate, X509Chain? chain, SslPolicyErrors errors)
    {
        var reasons = new List<string>();
        if (errors.HasFlag(SslPolicyErrors.RemoteCertificateNotAvailable)) reasons.Add("서버가 인증서를 보내지 않았습니다");
        if (errors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch)) reasons.Add($"인증서의 이름이 서버 주소와 다릅니다({certificate?.Subject})");
        foreach (var problem in chain?.ChainStatus ?? Array.Empty<X509ChainStatus>())
        {
            // Windows 는 끊긴 사슬을 인증서마다가 아니라 사슬 전체의 상태로만 알린다. 끊긴 곳은 마지막 인증서의 발급자다
            var element = problem.Status == X509ChainStatusFlags.PartialChain
                ? chain!.ChainElements.LastOrDefault()
                : chain!.ChainElements.FirstOrDefault(e => e.ChainElementStatus.Any(s => s.Status == problem.Status));
            var culprit = element?.Certificate ?? certificate;
            reasons.Add(problem.Status switch
            {
                X509ChainStatusFlags.NotTimeValid => $"인증서의 유효 기간이 아닙니다({culprit?.Subject}, {culprit?.NotBefore:yyyy-MM-dd} ~ {culprit?.NotAfter:yyyy-MM-dd})",
                X509ChainStatusFlags.PartialChain when _private is not null => $"발급자의 인증서가 ca_file 에 없습니다({culprit?.Issuer})",
                // 이름은 같지만 다시 만든 CA 는 서명 불일치로 나온다
                X509ChainStatusFlags.UntrustedRoot or X509ChainStatusFlags.PartialChain or X509ChainStatusFlags.NotSignatureValid => _private is null
                    ? $"신뢰하지 않는 발급자입니다({culprit?.Issuer}). 사설 CA 라면 ca_file 로 지정하세요"
                    : $"ca_file 의 CA 가 발급한 인증서가 아닙니다({culprit?.Issuer})",
                X509ChainStatusFlags.Revoked => $"폐기된 인증서입니다({culprit?.Subject})",
                X509ChainStatusFlags.RevocationStatusUnknown or X509ChainStatusFlags.OfflineRevocation => $"폐기 여부를 확인하지 못했습니다({culprit?.Subject})",
                X509ChainStatusFlags.NotValidForUsage => $"서버 인증용으로 발급된 인증서가 아닙니다({culprit?.Subject})",
                _ => $"{problem.Status}({culprit?.Subject})",
            });
        }
        if (reasons.Count == 0) reasons.Add(errors.ToString());
        return "서버 인증서를 신뢰할 수 없습니다: " + string.Join("; ", reasons.Distinct());
    }
}

/// <summary>mTLS 클라이언트 인증서.
/// Windows 의 TLS(SChannel)는 메모리에만 있는 키를 쓰지 못한다. PFX 로 바꿔 읽으면 실행마다 이름 없는 키 파일이 남으므로,
/// 이름을 고정한 CNG 키 하나에 담아 쓰고 지운다. 강제 종료로 남더라도 다음 실행이 덮어쓰고 설치 스크립트가 이름으로 찾아 지운다.</summary>
internal sealed class ClientCertificate : IDisposable
{
    internal const string KeyName = "swinventory-agent-mtls";
    private readonly CngKey? _stored;

    private ClientCertificate(X509Certificate2 certificate, CngKey? stored)
    {
        Certificate = certificate;
        _stored = stored;
    }

    public X509Certificate2 Certificate { get; }

    public static ClientCertificate Load(string certFile, string? keyFile)
    {
        try
        {
            var pem = X509Certificate2.CreateFromPemFile(certFile, keyFile);
            if (!OperatingSystem.IsWindows()) return new ClientCertificate(pem, null);
            using (pem) return Store(pem);
        }
        catch (Exception ex) when (ServerTrust.PemProblem(ex))
        {
            throw new ConfigException($"클라이언트 인증서를 읽지 못했습니다(client_cert={certFile}, client_key={keyFile}): {ex.Message}");
        }
    }

    private static ClientCertificate Store(X509Certificate2 pem)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        using var rsa = pem.GetRSAPrivateKey();
        using var ec = pem.GetECDsaPrivateKey();
        var (algorithm, material) = rsa is not null ? (CngAlgorithm.Rsa, CngPrivateKey.Of(rsa.ExportParameters(true)))
            : ec is not null ? (Curve(ec.KeySize), CngPrivateKey.Of(ec.ExportParameters(true)))
            : throw new CryptographicException("RSA 또는 EC 키만 쓸 수 있습니다");
        var creation = new CngKeyCreationParameters
        {
            Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider,
            KeyCreationOptions = CngKeyCreationOptions.OverwriteExistingKey,
            Parameters = { new CngProperty(material.Property, material.Blob, CngPropertyOptions.None) },
        };
        var key = CngKey.Create(algorithm, KeyName, creation);
        try
        {
            using var bare = X509CertificateLoader.LoadCertificate(pem.RawData);
            using AsymmetricAlgorithm handle = rsa is not null ? new RSACng(key) : new ECDsaCng(key);
            return new ClientCertificate(handle is RSA r ? bare.CopyWithPrivateKey(r) : bare.CopyWithPrivateKey((ECDsa)handle), key);
        }
        catch
        {
            key.Delete();
            throw;
        }
    }

    private static CngAlgorithm Curve(int bits)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        return bits switch { 256 => CngAlgorithm.ECDsaP256, 384 => CngAlgorithm.ECDsaP384, _ => CngAlgorithm.ECDsaP521 };
    }

    public void Dispose()
    {
        Certificate.Dispose();
        if (!OperatingSystem.IsWindows()) return;
        try { _stored?.Delete(); }
        catch (CryptographicException) { /* 같은 사용자의 다른 실행이 먼저 지웠다. 이미 끝난 전송을 실패로 만들지 않는다 */ }
    }
}

/// <summary>CNG 가 새 키의 재료로 받는 속성 이름과 값(bcrypt.h 의 BCRYPT_RSAKEY_BLOB·BCRYPT_ECCKEY_BLOB, 머리말은 리틀 엔디언 정수).</summary>
internal sealed record CngPrivateKey(string Property, byte[] Blob)
{
    public static CngPrivateKey Of(RSAParameters key) => new("RSAPRIVATEBLOB", Build(
        new[] { 0x32415352, key.Modulus!.Length * 8, key.Exponent!.Length, key.Modulus.Length, key.P!.Length, key.Q!.Length },
        key.Exponent, key.Modulus, key.P, key.Q));

    public static CngPrivateKey Of(ECParameters key)
    {
        var size = key.Q.X!.Length;
        var magic = size switch { 32 => 0x32534345, 48 => 0x34534345, 66 => 0x36534345, _ => throw new CryptographicException("P-256·P-384·P-521 키만 쓸 수 있습니다") };
        return new("ECCPRIVATEBLOB", Build(new[] { magic, size }, key.Q.X, key.Q.Y!, key.D!));
    }

    private static byte[] Build(int[] header, params byte[][] parts)
    {
        var blob = new byte[header.Length * sizeof(int) + parts.Sum(p => p.Length)];
        for (var i = 0; i < header.Length; i++) BinaryPrimitives.WriteInt32LittleEndian(blob.AsSpan(i * sizeof(int)), header[i]);
        var offset = header.Length * sizeof(int);
        foreach (var part in parts)
        {
            part.CopyTo(blob, offset);
            offset += part.Length;
        }
        return blob;
    }
}
