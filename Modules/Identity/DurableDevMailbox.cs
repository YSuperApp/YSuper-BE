using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using YSuper_BE.Data;

namespace YSuper_BE.Modules.Identity;

// Marker: the same scoped DbContext transaction must contain the account change and enqueue.
public interface ITransactionalAccountMailbox : IAccountVerificationMailbox { }

// No SMTP, provider integration, public mailbox route or cleartext destination column.
public sealed class DurableDevMailbox(AppDbContext db, IDataProtectionProvider protection,
    IdentityHttpOptions settings, TimeProvider clock) : ITransactionalAccountMailbox
{
    internal static IDataProtector Protector(IDataProtectionProvider provider, Guid id) =>
        provider.CreateProtector("YSuper.Identity.DevMailbox.v1").CreateProtector(id.ToString("D"));

    public Task DeliverAsync(string recipient, IdentityChallengeKind purpose, Guid challengeId, string secret,
        DateTimeOffset expiresAt, CancellationToken cancellationToken)
    {
        if (purpose is not (IdentityChallengeKind.VerifyEmail or IdentityChallengeKind.RecoverPassword) ||
            challengeId == Guid.Empty || secret.Length != 64 || !secret.All(Uri.IsHexDigit))
            throw new AccountMailboxUnavailableException();
        return EnqueueAsync(challengeId, new MailboxPayload(recipient, (int)purpose, challengeId, secret, expiresAt),
            cancellationToken);
    }

    public Task NotifyPasswordChangedAsync(string recipient, CancellationToken cancellationToken) =>
        EnqueueAsync(Guid.NewGuid(), new MailboxPayload(recipient, 3, null, null, clock.GetUtcNow().AddHours(1)), cancellationToken);

    private async Task EnqueueAsync(Guid id, MailboxPayload payload, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        if (db.Database.CurrentTransaction is null ||
            !settings.TestEmails.Contains(payload.Recipient, StringComparer.OrdinalIgnoreCase) ||
            !payload.Recipient.EndsWith("@example.invalid", StringComparison.OrdinalIgnoreCase) ||
            payload.ExpiresAt <= now || payload.ExpiresAt > now.AddDays(1))
            throw new AccountMailboxUnavailableException();
        try
        {
            var ciphertext = Protector(protection, id).Protect(JsonSerializer.Serialize(payload));
            // Do not use RETURNING or SELECT: runtime has only INSERT on this table.
            // A repeated challenge message is a no-op; the original encrypted payload is not replaced.
            await db.Database.ExecuteSqlInterpolatedAsync($"""
                INSERT INTO public."IdentityMailboxOutbox" ("Id","CreatedAt","ExpiresAt","AvailableAt","Ciphertext")
                VALUES ({id},{now},{payload.ExpiresAt},{now},{ciphertext}) ON CONFLICT DO NOTHING
                """, ct);
        }
        catch (Exception ex) when (ex is CryptographicException or NpgsqlException or InvalidOperationException)
        {
            throw new AccountMailboxUnavailableException();
        }
    }

    internal sealed record MailboxPayload(string Recipient, int Kind, Guid? ChallengeId, string? Secret, DateTimeOffset ExpiresAt)
    {
        public override string ToString() => "Redacted mailbox payload";
    }
}

// Private operator integration boundary. Not registered in the HTTP host or its services.
// It requires an independently authenticated operator DB connection and the matching encrypted key-ring provider.
// The caller must treat returned secrets as credentials; never serialize to logs/telemetry.
public sealed class DevMailboxOperator(NpgsqlDataSource source, IDataProtectionProvider protection, IReadOnlyList<string> testEmails)
{
    public const string DatabaseRole = "ysuper_mailbox_operator";

    public sealed class Lease
    {
        public required Guid MessageId { get; init; }
        public required Guid LeaseId { get; init; }
        public required string Recipient { get; init; }
        public required int Kind { get; init; }
        public required Guid? ChallengeId { get; init; }
        public required string? Secret { get; init; }
        public required DateTimeOffset ExpiresAt { get; init; }
        public required DateTimeOffset LeaseUntil { get; init; }
        public override string ToString() => "Redacted mailbox lease";
    }

    private Task<NpgsqlConnection> OpenAsync(CancellationToken ct) => OpenOperatorAsync(source,ct);

    private static async Task<NpgsqlConnection> OpenOperatorAsync(NpgsqlDataSource source,CancellationToken ct)
    {
        var conn = await source.OpenConnectionAsync(ct);
        try
        {
            await using var command = new NpgsqlCommand("SELECT current_user = 'ysuper_mailbox_operator' AND session_user = current_user", conn);
            if (await command.ExecuteScalarAsync(ct) is not true)
                throw new UnauthorizedAccessException("Dedicated mailbox operator login required.");
            return conn;
        }
        catch { await conn.DisposeAsync(); throw; }
    }

    public const int SweepBatchSize = 100;

    public sealed record MailboxCounts(long Pending,long Leased,long Completed,long Expired,long RetentionEligible);

    // Bounded, concurrency-safe scrub. Does not delete any rows or read/decrypt payloads.
    public Task<int> ExpireAsync(CancellationToken ct = default) => SweepAsync(source,ct);

    public static async Task<int> SweepAsync(NpgsqlDataSource source,CancellationToken ct = default)
    {
        await using var conn = await OpenOperatorAsync(source,ct);
        await using var command = new NpgsqlCommand("""
            WITH expired AS (
              SELECT "Id" FROM public."IdentityMailboxOutbox"
              WHERE "State" IN (0,1) AND ("ExpiresAt" <= clock_timestamp() OR
                ("Attempts" >= 5 AND ("State"=0 OR "LeaseUntil" <= clock_timestamp())))
              ORDER BY "ExpiresAt","Id" LIMIT 100 FOR UPDATE SKIP LOCKED
            )
            UPDATE public."IdentityMailboxOutbox" AS o
            SET "State"=3, "Ciphertext"=NULL, "LeaseId"=NULL, "LeaseUntil"=NULL,
                "AvailableAt"=clock_timestamp()
            FROM expired WHERE o."Id"=expired."Id"
            """, conn);
        return await command.ExecuteNonQueryAsync(ct);
    }

    public static async Task<MailboxCounts> StatusAsync(NpgsqlDataSource source,CancellationToken ct = default)
    {
        await using var conn=await OpenOperatorAsync(source,ct);
        await using var command=new NpgsqlCommand("""
            SELECT count(*) FILTER (WHERE "State"=0), count(*) FILTER (WHERE "State"=1),
                   count(*) FILTER (WHERE "State"=2), count(*) FILTER (WHERE "State"=3),
                   count(*) FILTER (WHERE "State" IN (2,3) AND "Ciphertext" IS NULL AND
                      "ExpiresAt" <= clock_timestamp()-interval '7 days' AND
                      "AvailableAt" <= clock_timestamp()-interval '7 days')
            FROM public."IdentityMailboxOutbox"
            """,conn);
        await using var reader=await command.ExecuteReaderAsync(ct);
        if(!await reader.ReadAsync(ct)) throw new InvalidOperationException("Mailbox status unavailable.");
        return new(reader.GetInt64(0),reader.GetInt64(1),reader.GetInt64(2),reader.GetInt64(3),reader.GetInt64(4));
    }

    public async Task<Lease?> ClaimAsync(CancellationToken ct = default)
    {
        await ExpireAsync(ct);
        await using var conn = await OpenAsync(ct);
        var lease = Guid.NewGuid();
        // Single statement obtains a durable lease. Concurrent workers skip locked rows.
        await using var command = new NpgsqlCommand("""
            WITH candidate AS (
                SELECT "Id" FROM public."IdentityMailboxOutbox"
                WHERE "ExpiresAt" > clock_timestamp() AND "Attempts" < 5 AND
                    (("State"=0 AND "AvailableAt" <= clock_timestamp()) OR
                     ("State"=1 AND "LeaseUntil" <= clock_timestamp()))
                ORDER BY "CreatedAt", "Id" LIMIT 1 FOR UPDATE SKIP LOCKED
            )
            UPDATE public."IdentityMailboxOutbox" AS o
            SET "State"=1, "Attempts"=o."Attempts"+1, "LeaseId"=@lease,
                "LeaseUntil"=least(clock_timestamp()+interval '60 seconds',o."ExpiresAt")
            FROM candidate WHERE o."Id"=candidate."Id"
            RETURNING o."Id",o."Ciphertext",o."ExpiresAt",o."LeaseUntil"
            """, conn);
        command.Parameters.AddWithValue("lease", lease);
        Guid id;
        string ciphertext;
        DateTimeOffset expires, leaseUntil;
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            if (!await reader.ReadAsync(ct)) return null;
            id = reader.GetGuid(0);
            ciphertext = reader.GetString(1);
            expires = reader.GetFieldValue<DateTimeOffset>(2);
            leaseUntil = reader.GetFieldValue<DateTimeOffset>(3);
        }
        try
        {
            var payload = JsonSerializer.Deserialize<DurableDevMailbox.MailboxPayload>(
                DurableDevMailbox.Protector(protection, id).Unprotect(ciphertext));
            // PG stores microseconds; compare to the encrypted expiration within one microsecond.
            if (payload is null || payload.ExpiresAt <= DateTimeOffset.UtcNow || leaseUntil <= DateTimeOffset.UtcNow ||
                Math.Abs((payload.ExpiresAt-expires).Ticks) > 10 ||
                !testEmails.Contains(payload.Recipient, StringComparer.OrdinalIgnoreCase) ||
                !payload.Recipient.EndsWith("@example.invalid", StringComparison.OrdinalIgnoreCase) ||
                (payload.Kind is 1 or 2 ? payload.ChallengeId != id || payload.Secret?.Length != 64
                    : payload.Kind != 3 || payload.ChallengeId is not null || payload.Secret is not null))
                throw new CryptographicException();
            return new Lease { MessageId=id, LeaseId=lease, Recipient=payload.Recipient, Kind=payload.Kind,
                ChallengeId=payload.ChallengeId, Secret=payload.Secret, ExpiresAt=expires, LeaseUntil=leaseUntil };
        }
        catch (Exception ex) when (ex is CryptographicException or JsonException)
        {
            // No payload, crypto exception, or database secret in returned error.
            throw new AccountMailboxUnavailableException();
        }
    }

    public Task<bool> CompleteAsync(Guid id, Guid lease, CancellationToken ct=default) => FinishAsync(id,lease,false,ct);
    public Task<bool> RetryAsync(Guid id, Guid lease, CancellationToken ct=default) => FinishAsync(id,lease,true,ct);

    private async Task<bool> FinishAsync(Guid id, Guid lease, bool retry, CancellationToken ct)
    {
        await using var conn = await OpenAsync(ct);
        await using var command = new NpgsqlCommand("""
            UPDATE public."IdentityMailboxOutbox" SET
                "State"=CASE WHEN NOT @retry THEN 2 WHEN "Attempts">=5 THEN 3 ELSE 0 END,
                "Ciphertext"=CASE WHEN NOT @retry OR "Attempts">=5 THEN NULL ELSE "Ciphertext" END,
                "AvailableAt"=clock_timestamp()+("Attempts"*interval '30 seconds'),
                "LeaseId"=NULL,"LeaseUntil"=NULL
            WHERE "Id"=@id AND "State"=1 AND "LeaseId"=@lease AND
                "ExpiresAt">clock_timestamp() AND "LeaseUntil">clock_timestamp()
            """,conn);
        command.Parameters.AddWithValue("id",id);
        command.Parameters.AddWithValue("lease",lease);
        command.Parameters.AddWithValue("retry",retry);
        return await command.ExecuteNonQueryAsync(ct)==1;
    }
}
