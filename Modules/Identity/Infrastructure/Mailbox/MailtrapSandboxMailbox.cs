using System.Globalization;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace YSuper_BE.Modules.Identity;

// DEV only. Keep credentials out of record-generated ToString and error details.
public sealed class MailtrapSandboxOptions
{
    public long SandboxId { get; }
    internal string ApiToken { get; }
    public MailtrapSandboxOptions(long sandboxId, string apiToken)
    {
        if (sandboxId <= 0 || string.IsNullOrWhiteSpace(apiToken) || apiToken.Length > 512 ||
            apiToken.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not '-' and not '_' and not '.'))
            throw new InvalidOperationException("Invalid DEV email sandbox configuration.");
        SandboxId = sandboxId;
        ApiToken = apiToken;
    }
    public override string ToString() => "DEV email sandbox (redacted)";
}

// Non-transactional DEV-only adapter: AccountVerificationService calls it after DB commit.
// No database access, separate worker, live-email endpoint or external retry. Resend is the DEV fallback.
public sealed class MailtrapSandboxMailbox(HttpClient http, IdentityHttpOptions settings, TimeProvider clock)
    : IAccountVerificationMailbox, IDisposable
{
    public Task DeliverAsync(string recipient, IdentityChallengeKind purpose, Guid challengeId, string secret,
        DateTimeOffset expiresAt, CancellationToken ct)
    {
        if (purpose is not (IdentityChallengeKind.VerifyEmail or IdentityChallengeKind.RecoverPassword) ||
            challengeId == Guid.Empty || secret.Length != 64 || !secret.All(Uri.IsHexDigit) ||
            expiresAt <= clock.GetUtcNow())
            throw new AccountMailboxUnavailableException();
        var subject = purpose == IdentityChallengeKind.VerifyEmail ? "YSuper DEV - Verify email" : "YSuper DEV - Reset password";
        // Plain text only; never put a recovery proof into a URL, subject or logs.
        return SendAsync(recipient, subject,
            $"DEV synthetic account only.\nChallenge ID: {challengeId:D}\nVerification code: {secret}\nExpires (UTC): {expiresAt.UtcDateTime:O}", ct);
    }

    public Task NotifyPasswordChangedAsync(string recipient, CancellationToken ct) =>
        SendAsync(recipient, "YSuper DEV - Password changed", "The synthetic test account password was changed.", ct);

    private async Task SendAsync(string recipient, string subject, string body, CancellationToken ct)
    {
        if (settings.SandboxMailbox is not { } sandbox ||
            settings.Issuer.AbsoluteUri != "https://ysuper-be-dev.onrender.com/" ||
            !settings.TestEmails.Contains(recipient, StringComparer.OrdinalIgnoreCase) ||
            !recipient.EndsWith("@example.invalid", StringComparison.OrdinalIgnoreCase))
            throw new AccountMailboxUnavailableException();
        // Fixed HTTPS testing endpoint; never accept an arbitrary host or the live sending API.
        using var request = new HttpRequestMessage(HttpMethod.Post,
            "https://sandbox.api.mailtrap.io/api/send/" + sandbox.SandboxId.ToString(CultureInfo.InvariantCulture));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", sandbox.ApiToken);
        request.Content = JsonContent.Create(new {
            from = new { email = "noreply@example.invalid", name = "YSuper DEV" },
            to = new[] { new { email = recipient } },
            subject,
            text = body
        });
        try
        {
            using var response = await http.SendAsync(request, ct);
            if (!response.IsSuccessStatusCode) throw new AccountMailboxUnavailableException();
            using var result = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
            if (!result.RootElement.TryGetProperty("success", out var success) || success.ValueKind != JsonValueKind.True)
                throw new AccountMailboxUnavailableException();
        }
        catch (Exception ex) when (ex is HttpRequestException or JsonException or InvalidOperationException or OperationCanceledException)
        {
            // Do not propagate provider payload, token, proof or recipient through exceptions/logs.
            throw new AccountMailboxUnavailableException();
        }
    }

    public void Dispose() => http.Dispose();
}
