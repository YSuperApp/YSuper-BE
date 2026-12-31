namespace YSuper_BE.Modules.Notifications;

// Versioned, deliberately narrow event: no rider name, location, fare, payment or free text.
// One completion per trip; eventId == correlationId (trip ID), stable across retries.
public sealed record TripNotification(Guid EventId, string Source, string Type, string Issuer,
    Guid Subject, DateTimeOffset OccurredAt, Guid CorrelationId, int Version)
{
    public const string YMo = "ymo";
    public const string Completed = "trip.completed";
    public const string DevIssuer = "https://ysuper-be-dev.onrender.com/";
    public bool IsValid(DateTimeOffset now) => Version == 1 && EventId != Guid.Empty &&
        EventId == CorrelationId && Subject != Guid.Empty && Source == YMo && Type == Completed &&
        Issuer == DevIssuer && OccurredAt.Offset == TimeSpan.Zero &&
        OccurredAt >= now.AddDays(-7) && OccurredAt <= now.AddMinutes(2);
    public long OccurredSecond => OccurredAt.ToUnixTimeSeconds();
}
public enum DeliveryOutcome { Accepted, Duplicate, Conflict }
public sealed record NotificationItem(Guid Id, string Type, DateTimeOffset OccurredAt, bool Read);
public sealed record NotificationPage(IReadOnlyList<NotificationItem> Items, Guid? NextCursor, int Unread, bool TripUpdatesEnabled);
