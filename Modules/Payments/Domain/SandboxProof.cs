using System.Globalization;
using System.Security.Cryptography;
using System.Text;
namespace YSuper_BE.Modules.Payments.Domain;

// Candidate sandbox contract, not an enabled PSP or a production payment policy.
public sealed record SandboxProof(Guid EventId,Guid IntentId,long AmountVnd,string Outcome,long UnixSeconds)
{
    public const long MaxFixtureAmount=100_000_000;
    public bool IsValid(DateTimeOffset now)=>EventId!=Guid.Empty&&IntentId!=Guid.Empty&&
        AmountVnd is >0 and <=MaxFixtureAmount&&Outcome is "captured" or "declined" or "unknown" &&
        UnixSeconds>=now.ToUnixTimeSeconds()-300&&UnixSeconds<=now.ToUnixTimeSeconds()+30;
    public byte[] Canonical()=>Encoding.UTF8.GetBytes(string.Join('|',"payment-sandbox-v1",
        EventId.ToString("D"),IntentId.ToString("D"),AmountVnd.ToString(CultureInfo.InvariantCulture),
        Outcome,UnixSeconds.ToString(CultureInfo.InvariantCulture)));
    public bool Verify(ReadOnlySpan<byte> key,ReadOnlySpan<byte> signature,DateTimeOffset now)
    {
        if(key.Length!=32||signature.Length!=32||!IsValid(now))return false;
        var digest=HMACSHA256.HashData(key,Canonical());
        try{return CryptographicOperations.FixedTimeEquals(digest,signature);}
        finally{CryptographicOperations.ZeroMemory(digest);}
    }
}
