using System.Text.Json.Serialization;
namespace YSuper_BE.Modules.Notifications;

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record TripEventInput(Guid EventId, string Source, string Type, string Issuer, Guid Subject,
    DateTimeOffset OccurredAt, Guid CorrelationId, int Version)
{
    public TripNotification Event() => new(EventId,Source,Type,Issuer,Subject,OccurredAt,CorrelationId,Version);
}
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record NotificationListInput(Guid? After);
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record NotificationReadInput(Guid Id);
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record NotificationPreferenceInput(bool? TripUpdatesEnabled);
