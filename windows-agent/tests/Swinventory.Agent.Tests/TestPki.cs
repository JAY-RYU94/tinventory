using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Swinventory.Agent.Tests;

/// <summary>테스트용 사설 PKI(CA·서버·클라이언트)와 SslStream 기반 최소 HTTPS 서버.</summary>
internal sealed class TestPki : IDisposable
{
    public string Dir { get; } = Fx.TempDir();
    public string CaPem => Path.Combine(Dir, "ca.pem");
    public string ClientPem => Path.Combine(Dir, "client.pem");
    public string ClientKey => Path.Combine(Dir, "client.key");
    public string IntermediatePem => _intermediate!.ExportCertificatePem();
    public X509Certificate2 Server { get; }
    private readonly X509Certificate2 _ca;
    private readonly X509Certificate2? _intermediate;

    public TestPki(bool serverAuth = true, string name = "test-ca", bool expired = false, bool intermediate = false, bool rsaClient = false)
    {
        _ca = Authority(name, null);
        File.WriteAllText(CaPem, _ca.ExportCertificatePem());
        _intermediate = intermediate ? Authority("test-intermediate", _ca) : null;

        Server = Issue("CN=server", serverAuth ? ServerAuth : ClientAuth, NewKey(), expired, sb => sb.AddIpAddress(IPAddress.Loopback));      // SAN 은 IP 127.0.0.1 만(localhost 없음)
        AsymmetricAlgorithm clientKey = rsaClient ? RSA.Create(2048) : NewKey();
        File.WriteAllText(ClientKey, clientKey.ExportPkcs8PrivateKeyPem());
        File.WriteAllText(ClientPem, Issue("CN=client", ClientAuth, clientKey).ExportCertificatePem());
    }

    private const string ServerAuth = "1.3.6.1.5.5.7.3.1", ClientAuth = "1.3.6.1.5.5.7.3.2";

    private static ECDsa NewKey() => ECDsa.Create(ECCurve.NamedCurves.nistP256);   // RSA 키를 만드는 시간이 시험 시간의 대부분이었다

    private static X509Certificate2 Authority(string name, X509Certificate2? issuer)
    {
        var key = NewKey();
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        if (issuer is null) return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-10), DateTimeOffset.UtcNow.AddDays(2));
        using var issued = request.Create(issuer, DateTimeOffset.UtcNow.AddDays(-9), DateTimeOffset.UtcNow.AddDays(1), RandomNumberGenerator.GetBytes(8));
        return issued.CopyWithPrivateKey(key);
    }

    private X509Certificate2 Issue(string subject, string purpose, AsymmetricAlgorithm key, bool expired = false, Action<SubjectAlternativeNameBuilder>? san = null)
    {
        var request = key is RSA rsa ? new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : new CertificateRequest(subject, (ECDsa)key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | (key is RSA ? X509KeyUsageFlags.KeyEncipherment : 0), true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new(purpose) }, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        if (san is not null)
        {
            var sb = new SubjectAlternativeNameBuilder();
            san(sb);
            request.CertificateExtensions.Add(sb.Build());
        }
        var issuer = _intermediate ?? _ca;
        var generator = X509SignatureGenerator.CreateForECDsa(issuer.GetECDsaPrivateKey()!);
        using var issued = request.Create(issuer.SubjectName, generator, DateTimeOffset.UtcNow.AddDays(-8), DateTimeOffset.UtcNow.AddDays(expired ? -3 : 1), RandomNumberGenerator.GetBytes(8));
        return key is RSA r ? issued.CopyWithPrivateKey(r) : issued.CopyWithPrivateKey((ECDsa)key);
    }

    public HttpsServer Serve(bool requireClientCert, bool sendIntermediate = true) => new(Server, _ca, sendIntermediate ? _intermediate : null, requireClientCert);

    public void Dispose()
    {
        Server.Dispose();
        _ca.Dispose();
        _intermediate?.Dispose();
        Fx.Remove(Dir);
    }
}

internal sealed class HttpsServer : IDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly Thread _thread;
    private volatile bool _stop;
    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;
    public int Handled;

    public HttpsServer(X509Certificate2 cert, X509Certificate2 ca, X509Certificate2? intermediate, bool requireClientCert)
    {
        var identity = SslStreamCertificateContext.Create(Usable(cert), intermediate is null ? null : new X509Certificate2Collection(intermediate), offline: true);
        _listener.Start();
        _thread = new Thread(() =>
        {
            while (!_stop)
            {
                try { Handle(_listener.AcceptTcpClient(), identity, ca, requireClientCert); }
                catch (Exception) when (_stop) { return; }
                catch (Exception) { /* 핸드셰이크 실패 등 — 다음 연결로 */ }
            }
        }) { IsBackground = true };
        _thread.Start();
    }

    // Windows 의 TLS 는 메모리에만 있는 키로 서버 노릇을 할 수 없다
    private static X509Certificate2 Usable(X509Certificate2 cert) =>
        OperatingSystem.IsWindows() ? X509CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pfx), null) : cert;

    private void Handle(TcpClient tcp, SslStreamCertificateContext identity, X509Certificate2 ca, bool requireClientCert)
    {
        using (tcp)
        using (var ssl = new SslStream(tcp.GetStream(), false, (_, c, chain, _) =>
               {
                   if (!requireClientCert) return true;
                   if (c is null) return false;
                   using var ch = new X509Chain();
                   ch.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                   ch.ChainPolicy.CustomTrustStore.Add(ca);
                   ch.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                   return ch.Build(new X509Certificate2(c));
               }))
        {
            ssl.AuthenticateAsServer(new SslServerAuthenticationOptions { ServerCertificateContext = identity, ClientCertificateRequired = requireClientCert });
            var buf = new List<byte>();
            var one = new byte[1];
            while (!(buf.Count >= 4 && buf[^4] == '\r' && buf[^3] == '\n' && buf[^2] == '\r' && buf[^1] == '\n'))
            {
                if (ssl.Read(one, 0, 1) == 0) return;
                buf.Add(one[0]);
            }
            var head = Encoding.ASCII.GetString(buf.ToArray());
            var len = head.Split("\r\n").Where(l => l.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                .Select(l => int.Parse(l.Split(':')[1].Trim())).FirstOrDefault();
            if (head.Contains("Expect: 100-continue", StringComparison.Ordinal)) ssl.Write("HTTP/1.1 100 Continue\r\n\r\n"u8);
            var body = new byte[len];
            for (var read = 0; read < len;) { var n = ssl.Read(body, read, len - read); if (n == 0) break; read += n; }
            Interlocked.Increment(ref Handled);
            ssl.Write(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"));
            ssl.Flush();
        }
    }

    public void Dispose()
    {
        _stop = true;
        _listener.Stop();
    }
}
