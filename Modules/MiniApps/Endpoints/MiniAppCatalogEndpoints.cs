using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace YSuper_BE.Modules.MiniApps;

/// <summary>Phase 04 registry transport. Deliberately not mounted in the app host until G3.
/// No launch can succeed until the real authenticated, session-bound exchange is implemented.</summary>
public static class MiniAppCatalogEndpoints
{
    public static void MapDisabledMiniAppCatalog(this IEndpointRouteBuilder routes)
    {
        routes.MapGet("/api/mini-apps", (HttpContext context) =>
        {
            context.Response.Headers.CacheControl = "no-store";
            return Results.Ok(MiniAppCatalog.List());
        });

        routes.MapPost("/api/mini-apps/{slug}/launch", (HttpContext context, string slug) =>
        {
            context.Response.Headers.CacheControl = "no-store";
            // Unknown and disabled are indistinguishable at the wire. No user input is a redirect.
            _ = MiniAppCatalog.CheckLaunch(slug);
            return Results.NotFound();
        });
    }
}
