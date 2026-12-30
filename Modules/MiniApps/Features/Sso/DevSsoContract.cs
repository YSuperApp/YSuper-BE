using System.Security.Cryptography;
using System.Text;

namespace YSuper_BE.Modules.MiniApps;

// Pure D-012 DEV contract. No HTTP endpoint, credential store or grant issuance is enabled.
// The future persistence adapter MUST atomically consume codes and check the authoritative
// host session in the same transaction; these predicates are necessary, not sufficient.
public static class DevSsoContract
{
    public const string Client = "ymo-web-dev";
    public const string Audience = "ymo-api-dev";
    public const string Scope = "ymo.customer";
    public const string Issuer = "https://ysuper-be-dev.onrender.com/";
    public const string Callback = "https://ymo-fe-user.vercel.app/api/superapp/callback";
    public const string HostOrigin = "https://ysuper-fe-dev.vercel.app";
    public static readonly TimeSpan CodeLifetime = TimeSpan.FromSeconds(60);
    public static readonly TimeSpan LeaseLifetime = TimeSpan.FromMinutes(5);

    public static bool ValidRequest(string? client, string? redirect, string? method, string? challenge,
        string? state, string? nonce) => client == Client && redirect == Callback && method == "S256" &&
        IsBase64Url43(challenge) && IsBase64Url43(state) && IsBase64Url43(nonce);

    public static bool ValidProof(string? verifier, string? expectedChallenge)
    {
        if (verifier is null || verifier.Length is < 43 or > 128 || !verifier.All(IsUnreserved) ||
            !IsBase64Url43(expectedChallenge)) return false;
        var sha = SHA256.HashData(Encoding.ASCII.GetBytes(verifier));
        var actual = Convert.ToBase64String(sha).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        return CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(actual), Encoding.ASCII.GetBytes(expectedChallenge!));
    }

    public static bool ValidHost(HostSessionSnapshot? host, DateTimeOffset now) =>
        host is { Active: true, Role: "Customer", Issuer: Issuer } &&
        !string.IsNullOrWhiteSpace(host.Subject) && !string.IsNullOrWhiteSpace(host.SessionId) && host.AbsoluteExpiry > now;

    public static bool CanExchange(CodeBinding code, HostSessionSnapshot? host, string? client,
        string? redirect, string? verifier, string? state, string? nonce, DateTimeOffset now,
        bool consumed, bool authenticatedService) =>
        authenticatedService && !consumed && ValidHost(host, now) && client == Client && redirect == Callback &&
        code.Client == client && code.Redirect == redirect && code.State == state && code.Nonce == nonce &&
        code.Issuer == Issuer && code.Scope == Scope && code.Subject == host!.Subject && code.SessionId == host.SessionId &&
        code.IssuedAt <= now && code.ExpiresAt > now && code.ExpiresAt - code.IssuedAt <= CodeLifetime &&
        code.ExpiresAt <= host.AbsoluteExpiry && ValidProof(verifier, code.Challenge);

    public static bool CanUseLease(LeaseBinding lease, HostSessionSnapshot? host, DateTimeOffset now,
        bool authenticatedService, bool revoked) => authenticatedService && !revoked && ValidHost(host, now) &&
        lease.Client == Client && lease.Audience == Audience && lease.Scope == Scope && lease.Issuer == Issuer &&
        lease.Subject == host!.Subject && lease.SessionId == host.SessionId && lease.IssuedAt <= now &&
        lease.ExpiresAt > now && lease.ExpiresAt - lease.IssuedAt <= LeaseLifetime && lease.ExpiresAt <= host.AbsoluteExpiry;

    private static bool IsBase64Url43(string? v) => v is { Length: 43 } && v.All(c => IsAlphaNumeric(c) || c is '-' or '_');
    private static bool IsAlphaNumeric(char c) => c is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9';
    private static bool IsUnreserved(char c) => IsAlphaNumeric(c) || c is '-' or '_' or '.' or '~';
}

// Internal authoritative snapshots only, never accepted from a browser request.
public sealed record HostSessionSnapshot(string Issuer, string Subject, string SessionId, string Role, bool Active, DateTimeOffset AbsoluteExpiry);
public sealed record CodeBinding(string Client, string Redirect, string State, string Nonce, string Challenge, string Issuer,
    string Subject, string SessionId, string Scope, DateTimeOffset IssuedAt, DateTimeOffset ExpiresAt);
public sealed record LeaseBinding(string Client, string Audience, string Scope, string Issuer, string Subject,
    string SessionId, DateTimeOffset IssuedAt, DateTimeOffset ExpiresAt);
