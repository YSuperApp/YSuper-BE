using System.ComponentModel.DataAnnotations;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Xml;
using System.Xml.Linq;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.DataProtection.Repositories;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using YSuper_BE.Modules.Identity;

namespace YSuper.MailboxOperator;

public interface IOperatorTerminal
{
    bool IsPrivateInteractive { get; }
    string? ReadLine();
    void Output(string line);
    void Reveal(string line);
    void Audit(string line);
}

public sealed class ConsoleTerminal : IOperatorTerminal
{
    public bool IsPrivateInteractive => !Console.IsInputRedirected &&
        !Console.IsOutputRedirected && !Console.IsErrorRedirected &&
        !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("TERM")) &&
        Environment.GetEnvironmentVariable("TERM") != "dumb";
    public string? ReadLine() => Console.ReadLine();
    public void Output(string line) => Console.WriteLine(line);
    public void Reveal(string line)
    {
        if(!IsPrivateInteractive) throw new InvalidOperationException("Private terminal required.");
        Console.WriteLine(line);
    }
    public void Audit(string line) => Console.Error.WriteLine(line);
}

// The only executable entry point is a console program outside the backend web project.
// Do not publish this tool with the web host or provide an HTTP/SMTP transport.
public static class OperatorCli
{
    private const string DevHost="ep-flat-heart-brsjan71.c-6.ap-southeast-1.aws.neon.tech";
    private const string DevIssuer="https://ysuper-be-dev.onrender.com/";
    private const string CiIssuer="https://127.0.0.1:5298/";

    public static async Task<int> RunAsync(string[] args, Func<string,string?> env,
        IOperatorTerminal terminal, CancellationToken ct=default)
    {
        if(args.Length!=1 || args[0] is not ("status" or "sweep" or "claim"))
        {
            terminal.Output("Usage: IdentityMailboxOperator status | sweep | claim");
            return 2;
        }
        var command=args[0];
        // Reject noninteractive claim before accessing secrets, database, or leasing rows.
        if(command=="claim" && !terminal.IsPrivateInteractive)
        {
            Audit("denied-noninteractive");
            return 2;
        }
        try
        {
            var mode=env("YSUPER_MAILBOX_TARGET");
            var ci=mode=="ci" && env("GITHUB_ACTIONS")=="true";
            if(!ci && (mode!="dev" || env("GITHUB_ACTIONS")=="true")) throw new InvalidOperationException("Explicit DEV target required.");
            var password=env("YSUPER_MAILBOX_OPERATOR_PASSWORD");
            if(string.IsNullOrWhiteSpace(password)) throw new InvalidOperationException("Missing operator credential.");
            var builder=new NpgsqlConnectionStringBuilder
            {
                Host=ci?"127.0.0.1":DevHost, Port=5432,
                Database=ci?"ysuper_ci":"ysuper", Username=DevMailboxOperator.DatabaseRole,
                Password=password, SslMode=ci?SslMode.Disable:SslMode.VerifyFull,
                Pooling=false, Timeout=10, CommandTimeout=15,
                IncludeErrorDetail=false, ApplicationName="YSuper DEV mailbox operator"
            };
            await using var source=NpgsqlDataSource.Create(builder.ConnectionString);
            if(command=="status")
            {
                var counts=await DevMailboxOperator.StatusAsync(source,ct);
                terminal.Output($"pending={counts.Pending} leased={counts.Leased} completed={counts.Completed} expired={counts.Expired} retention_eligible={counts.RetentionEligible}");
                Audit("ok");
                return 0;
            }
            if(command=="sweep")
            {
                int count=await DevMailboxOperator.SweepAsync(source,ct);
                terminal.Output($"scrubbed={count} batch_limit={DevMailboxOperator.SweepBatchSize}");
                Audit("ok");
                return 0;
            }

            var emails=ReadAllowlist(env("YSUPER_MAILBOX_TEST_EMAILS"));
            terminal.Output("Private, non-recorded terminal only. Reveal one synthetic DEV message? Type REVEAL to continue.");
            if(terminal.ReadLine()!="REVEAL")
            {
                Audit("cancelled");
                return 0;
            }
            var certificates=new List<X509Certificate2>();
            try
            {
                for(var i=0;i<3;i++)
                {
                    var path=env($"YSUPER_MAILBOX_DP_PFX_{i}");
                    var pass=env($"YSUPER_MAILBOX_DP_PASSWORD_{i}");
                    if(string.IsNullOrEmpty(path) && string.IsNullOrEmpty(pass))
                    {
                        if(Enumerable.Range(i+1,2-i).Any(j=>env($"YSUPER_MAILBOX_DP_PFX_{j}") is not null ||
                            env($"YSUPER_MAILBOX_DP_PASSWORD_{j}") is not null))
                            throw new InvalidOperationException("Noncontiguous DP certificates.");
                        break;
                    }
                    if(string.IsNullOrWhiteSpace(path) || string.IsNullOrWhiteSpace(pass) ||
                        !Path.IsPathFullyQualified(path)) throw new InvalidOperationException("Missing DP certificate.");
                    var certificate=X509CertificateLoader.LoadPkcs12FromFile(path,pass,X509KeyStorageFlags.EphemeralKeySet);
                    certificates.Add(certificate);
                    using var rsa=certificate.GetRSAPrivateKey();
                    if(rsa is null || rsa.KeySize<2048 ||
                        certificate.Extensions.OfType<X509KeyUsageExtension>().SingleOrDefault()?.KeyUsages
                            .HasFlag(X509KeyUsageFlags.KeyEncipherment)!=true ||
                        certificate.Extensions.OfType<X509BasicConstraintsExtension>().Any(e=>e.CertificateAuthority))
                        throw new InvalidOperationException("Invalid DP certificate.");
                }
                if(certificates.Count==0) throw new InvalidOperationException("Missing DP certificates.");
                var services=new ServiceCollection();
                services.AddLogging(); // No provider or payload logging.
                var repository=new ReadOnlyEncryptedKeyRepository(source);
                // Preflight the encrypted ring before leasing; no key generation or key writes.
                if(repository.GetAllElements().Count==0) throw new InvalidOperationException("Key ring unavailable.");
                services.AddDataProtection().SetApplicationName("YSuper.Identity:"+(ci?CiIssuer:DevIssuer))
                    .DisableAutomaticKeyGeneration().UnprotectKeysWithAnyCertificate(certificates.ToArray());
                services.Configure<KeyManagementOptions>(o=>o.XmlRepository=repository);
                await using var provider=services.BuildServiceProvider();
                var keys=provider.GetRequiredService<IKeyManager>().GetAllKeys();
                if(keys.Count==0 || keys.Any(k=>k.IsRevoked || k.CreateEncryptor() is null))
                    throw new InvalidOperationException("Key ring cannot be decrypted.");
                var mailbox=new DevMailboxOperator(source,provider.GetRequiredService<IDataProtectionProvider>(),emails);
                var lease=await mailbox.ClaimAsync(ct);
                if(lease is null)
                {
                    terminal.Output("No available message.");
                    Audit("empty");
                    return 0;
                }
                if(lease.LeaseUntil<=DateTimeOffset.UtcNow || !terminal.IsPrivateInteractive)
                {
                    Audit("lease-unavailable");
                    return 1;
                }
                // This is the ONLY path that emits proof, after explicit human consent and TTY checks.
                // Do not print lease identifiers, SQL, serialized objects, passwords or key material.
                terminal.Reveal($"Recipient: {lease.Recipient}");
                terminal.Reveal($"Message: {lease.Kind switch {1=> "Verify email",2=>"Recover password",_=>"Password changed"}}");
                if(lease.ChallengeId is Guid challenge)
                {
                    terminal.Reveal($"Challenge: {challenge:D}");
                    terminal.Reveal($"Proof: {lease.Secret}");
                }
                terminal.Output("Transfer directly to the intended synthetic DEV tester, then type ACK. Type RETRY to release with backoff. Other input leaves the lease to expire.");
                var decision=terminal.ReadLine();
                var completed=decision switch
                {
                    "ACK"=>await mailbox.CompleteAsync(lease.MessageId,lease.LeaseId,ct),
                    "RETRY"=>await mailbox.RetryAsync(lease.MessageId,lease.LeaseId,ct),
                    _=>false
                };
                terminal.Output(completed ? "Transition committed." : "Not acknowledged; lease may expire and retry.");
                Audit(completed ? (decision=="ACK"?"acknowledged":"retry") : "unacknowledged");
                return completed?0:1;
            }
            finally { foreach(var certificate in certificates) certificate.Dispose(); }
        }
        catch (OperationCanceledException) { Audit("cancelled"); return 1; }
        catch (Exception)
        {
            // Never echo exception messages, config, credentials, IDs, SQL or decrypted content.
            Audit("failed");
            return 1;
        }

        void Audit(string outcome)=>terminal.Audit($"utc={DateTimeOffset.UtcNow:O} command={command} outcome={outcome}");
    }

    private static IReadOnlyList<string> ReadAllowlist(string? value)
    {
        var emails=(value??"").Split(',');
        if(emails.Length is <2 or >10 || emails.Distinct(StringComparer.OrdinalIgnoreCase).Count()!=emails.Length ||
            emails.Any(e=>e.Length>254 || e!=e.Trim() || !e.EndsWith("@example.invalid",StringComparison.OrdinalIgnoreCase) ||
                !new EmailAddressAttribute().IsValid(e)))
            throw new InvalidOperationException("Invalid synthetic allowlist.");
        return emails;
    }
}

// A separate, strict, read-only XML repository with no AppDbContext or key-generation path.
// Current runtime's readiness also requires every stored key to be encrypted.
internal sealed class ReadOnlyEncryptedKeyRepository(NpgsqlDataSource source) : IXmlRepository
{
    public IReadOnlyCollection<XElement> GetAllElements()
    {
        using var conn=source.OpenConnection();
        using(var guard=new NpgsqlCommand("SELECT current_user='ysuper_mailbox_operator' AND session_user=current_user",conn))
            if(guard.ExecuteScalar() is not true) throw new UnauthorizedAccessException("Dedicated login required.");
        using var command=new NpgsqlCommand("""
            SELECT "Xml" FROM public."DataProtectionKeys" ORDER BY "Id" LIMIT 101
            """,conn);
        using var reader=command.ExecuteReader();
        var result=new List<XElement>();
        while(reader.Read())
        {
            if(result.Count>=100 || reader.IsDBNull(0)) throw new InvalidOperationException("Invalid key ring.");
            var xml=reader.GetString(0);
            if(xml.Length>65536) throw new InvalidOperationException("Invalid key ring.");
            using var parser=XmlReader.Create(new StringReader(xml),new XmlReaderSettings{
                DtdProcessing=DtdProcessing.Prohibit, XmlResolver=null, MaxCharactersInDocument=65536});
            var element=XElement.Load(parser);
            if(element.Name.LocalName!="key" ||
                !element.Descendants().Any(e=>e.Name.LocalName=="encryptedSecret") ||
                element.Descendants().Any(e=>e.Name.LocalName=="masterKey"))
                throw new InvalidOperationException("Unencrypted key ring.");
            result.Add(element);
        }
        return result.AsReadOnly();
    }

    public void StoreElement(XElement element,string friendlyName) =>
        throw new NotSupportedException("Operator key repository is read-only.");
}
