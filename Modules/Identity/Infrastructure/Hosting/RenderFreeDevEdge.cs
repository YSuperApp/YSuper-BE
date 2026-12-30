using Microsoft.AspNetCore.Http;

namespace YSuper_BE.Modules.Identity;

// Strict opt-in for ONE Free DEV service whose ingress is exclusively Render's
// HTTPS-terminating edge. This is a provider topology contract, not IP trust.
public sealed class RenderFreeDevEdge
{
    public const string Host = "ysuper-be-dev.onrender.com";
    public const string ProbePath = "/.well-known/ysuper-dev-transport";
    private readonly bool probe;
    private readonly bool identity;

    private RenderFreeDevEdge(bool probe, bool identity)
    {
        this.probe = probe;
        this.identity = identity;
    }

    public static RenderFreeDevEdge? Load(IConfiguration config)
    {
        var section = config.GetSection("IdentityServer:RenderFreeEdge");
        var probe = section.GetValue<bool>("ProbeEnabled");
        if (!section.GetValue<bool>("Enabled"))
        {
            if (probe) throw new InvalidOperationException("Render DEV transport probe requires edge mode.");
            return null;
        }

        // No generic Render mode and no implicit enrollment when the service moves.
        // Provider does not expose its current plan as a documented runtime
        // variable: the operator MUST independently verify Free/non-private
        // ingress before setting this flag, and disable it before changing plan.
        var identity = config.GetValue<bool>("IdentityServer:Enabled");
        if (config["RENDER_SERVICE_ID"] != "srv-dcp0q47lk1mc738f8njg" ||
            config["RENDER_SERVICE_NAME"] != "ysuper-be-dev" ||
            config["RENDER_SERVICE_TYPE"] != "web" ||
            config["RENDER_EXTERNAL_HOSTNAME"] != Host ||
            config["RENDER_EXTERNAL_URL"] != "https://" + Host ||
            config["RENDER_GIT_BRANCH"] != "dev" ||
            config["IdentityServer:Issuer"] != "https://" + Host + "/" ||
            config.GetValue<bool>("ASPNETCORE_FORWARDEDHEADERS_ENABLED") ||
            config.GetValue<bool>("FORWARDEDHEADERS_ENABLED") ||
            config.GetSection("IdentityServer:TrustedProxyAddresses").GetChildren().Any() ||
            (probe && identity))
            throw new InvalidOperationException("Render Free DEV edge configuration is incompatible with this service or identity mode.");

        return new(probe, identity);
    }

    // Do not read Forwarded / X-Forwarded-For or X-Forwarded-Host. The public
    // edge redirects HTTP before forwarding; Free has no private ingress and
    // the bound app port is not publicly reachable. Given that independently
    // verified contract, an exact single HTTPS scheme marker is an additional
    // fail-closed compatibility check, not an authentication factor.
    public static bool TryApply(HttpRequest request)
    {
        if (!string.Equals(request.Host.Host, Host, StringComparison.OrdinalIgnoreCase) ||
            (request.Host.Port ?? 443) != 443 ||
            !(request.Scheme == "http" || request.Scheme == "https") ||
            !request.Headers.TryGetValue("X-Forwarded-Proto", out var proto) ||
            proto.Count != 1 || proto[0] != "https")
            return false;

        request.Scheme = "https";
        return true;
    }

    public void Apply(WebApplication app)
    {
        app.Use(async (context, next) =>
        {
            if (context.Request.Path.Equals(ProbePath, StringComparison.Ordinal))
            {
                context.Response.Headers.CacheControl = "no-store";
                if (!probe || !HttpMethods.IsGet(context.Request.Method))
                {
                    context.Response.StatusCode = StatusCodes.Status404NotFound;
                    return;
                }
                if (!TryApply(context.Request))
                {
                    context.Response.StatusCode = StatusCodes.Status400BadRequest;
                    return;
                }
                await context.Response.WriteAsJsonAsync(new { status = "edge-preflight-ok" });
                return;
            }
            if (identity && (IdentityHttpHost.IsFlowPath(context.Request.Path) ||
                context.Request.Path.StartsWithSegments("/.well-known", StringComparison.OrdinalIgnoreCase) ||
                context.Request.Path.StartsWithSegments("/api/mini-apps", StringComparison.OrdinalIgnoreCase)) &&
                !TryApply(context.Request))
            {
                context.Response.Headers.CacheControl = "no-store";
                context.Response.StatusCode = StatusCodes.Status400BadRequest;
                return;
            }
            await next(context);
        });
    }
}
