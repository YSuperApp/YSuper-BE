using System.Text;
using System.Text.Encodings.Web;
using OpenIddict.Abstractions;

namespace YSuper_BE.Modules.Identity;

// Render only behind the actual UserFlows gate, after OpenIddict validates the request.
// All dynamic HTML attributes/text are encoded. No inline scripts, third-party content or tokens in URLs.
public static class IdentityInteractionPage
{
    public const string ProofField="ysuper_consent";
    public const string DecisionField="ysuper_decision";
    public static bool WantsHtml(HttpContext http) =>
        http.Request.GetTypedHeaders().Accept?.Any(a=>
            string.Equals(a.MediaType.Value,"text/html",StringComparison.OrdinalIgnoreCase) && (a.Quality??1)>0)==true;
    private static string E(string? text)=>HtmlEncoder.Default.Encode(text??"");
    public static IResult Login(HttpContext http)
    {
        Headers(http);
        return Results.Content(Layout("Đăng nhập YSuper DEV","""
          <p>Chỉ dành cho tài khoản thử nghiệm đã được xác minh. Nhập mật khẩu ở trang Identity của YSuper.</p>
          <form id="login" method="post" action="/identity/login" autocomplete="on">
          <label for="email">Email thử nghiệm</label><input id="email" name="email" type="email" autocomplete="username" maxlength="254" required>
          <label for="password">Mật khẩu</label><input id="password" name="password" type="password" autocomplete="current-password" maxlength="256" required>
          <button type="submit" id="submit" disabled>Đăng nhập</button>
          <p id="status" role="status" aria-live="polite">Đang chuẩn bị bảo mật…</p>
          </form><noscript>Vui lòng bật JavaScript để thực hiện đăng nhập an toàn.</noscript>
          """,true),"text/html; charset=utf-8",Encoding.UTF8);
    }
    public static IResult Consent(HttpContext http,OpenIddictRequest oidc,string csrf,string proof)
    {
        Headers(http, new Uri(oidc.RedirectUri!).GetLeftPart(UriPartial.Authority));
        var fields=new Dictionary<string,string?> {
            ["client_id"]=oidc.ClientId,["redirect_uri"]=oidc.RedirectUri,["response_type"]=oidc.ResponseType,
            ["response_mode"]=oidc.ResponseMode,["scope"]=oidc.Scope,["state"]=oidc.State,["nonce"]=oidc.Nonce,
            ["code_challenge"]=oidc.CodeChallenge,["code_challenge_method"]=oidc.CodeChallengeMethod,
            ["__RequestVerificationToken"]=csrf,[ProofField]=proof
        };
        // HTML form preserves the exact protocol values bound by ConsentProof. No return URL supplied by UI.
        var hidden=string.Concat(fields.Where(x=>x.Value is not null).Select(x=>
            $"<input type=\"hidden\" name=\"{E(x.Key)}\" value=\"{E(x.Value)}\">"));
        var scopes=string.Concat(oidc.GetScopes().Select(scope=>"<li>"+E(scope switch {
            "openid"=>"Xác nhận danh tính", "profile.read"=>"Đọc hồ sơ", "profile.write"=>"Chỉnh sửa hồ sơ",
            "offline_access"=>"Duy trì phiên theo chính sách", "admin.read"=>"Đọc thông tin quản trị", _=>scope
        })+"</li>"));
        var body=$"""
          <p>Ứng dụng <strong>{E(oidc.ClientId)}</strong> yêu cầu:</p>
          <ul>{scopes}</ul><p>Chỉ đồng ý nếu bạn chủ động bắt đầu đăng nhập.</p>
          <form method="post" action="/connect/authorize">{hidden}
          <button type="submit" name="{DecisionField}" value="approve">Đồng ý và tiếp tục</button>
          <button class="secondary" type="submit" name="{DecisionField}" value="deny">Từ chối</button>
          </form>
          """;
        return Results.Content(Layout("Xác nhận cấp quyền",body,false),"text/html; charset=utf-8",Encoding.UTF8);
    }
    private static void Headers(HttpContext http,string? callbackOrigin=null)
    {
        http.Response.Headers["Content-Security-Policy"]="default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'self'"+(callbackOrigin is null?"":" "+callbackOrigin)+"; frame-ancestors 'none'; base-uri 'none'";
        http.Response.Headers["X-Frame-Options"]="DENY";
        http.Response.Headers["Cross-Origin-Opener-Policy"]="same-origin";
        http.Response.Headers["Referrer-Policy"]="no-referrer";
        http.Response.Headers["Cache-Control"]="no-store";
    }
    private static string Layout(string title,string body,bool script)=>$"""
        <!doctype html><html lang="vi"><head><meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>{E(title)} | YSuper</title><link rel="stylesheet" href="/identity/interaction.css">
        {(script?"<script src=\"/identity/interaction.js\" defer></script>":"")}</head>
        <body><main><div class="brand">YSuper</div><h1>{E(title)}</h1>{body}</main></body></html>
        """;
    public static IResult Script()=>Results.Content("""
        (() => {
          'use strict';
          const form = document.getElementById('login');
          const submit = document.getElementById('submit');
          const status = document.getElementById('status');
          if (!form || !submit || !status) return;
          let busy = false;
          form.addEventListener('submit', async event => {
            event.preventDefault();
            if (busy) return;
            busy = true; submit.disabled = true;
            status.textContent = 'Đang đăng nhập…';
            try {
              const response = await fetch('/identity/csrf', {cache:'no-store', credentials:'same-origin', redirect:'error'});
              if (!response.ok) throw new Error();
              const data = await response.json();
              if (typeof data.csrf !== 'string') throw new Error();
              const login = await fetch('/identity/login', {
                method:'POST', cache:'no-store', credentials:'same-origin', redirect:'error',
                headers:{'Content-Type':'application/json','X-CSRF-TOKEN':data.csrf},
                body:JSON.stringify({email:form.elements.email.value,password:form.elements.password.value})
              });
              form.elements.password.value = '';
              if (login.status === 204) { location.reload(); return; }
              status.textContent = login.status === 429 ? 'Vui lòng chờ trước khi thử lại.' : 'Không đăng nhập được. Kiểm tra thông tin hoặc trạng thái xác minh.';
            } catch { form.elements.password.value = ''; status.textContent = 'Không thể kết nối. Vui lòng thử lại.'; }
            busy = false; submit.disabled = false;
          });
          status.textContent = ''; submit.disabled = false;
        })();
        ""","text/javascript; charset=utf-8",Encoding.UTF8);
    public static IResult Style()=>Results.Content("""
        :root{color-scheme:light;font-family:system-ui,sans-serif;color:#17193d;background:#f3f5ff}
        *{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:20px}
        main{background:#fff;border-radius:24px;padding:clamp(22px,5vw,40px);width:min(100%,460px);box-shadow:0 12px 50px #202a6220}
        .brand{font-size:24px;font-weight:850;color:#2859ee}h1{font-size:1.65rem}p,li{line-height:1.6;color:#4c5270}
        label{display:block;font-weight:650;margin-top:16px}input,button{font:inherit;width:100%;min-height:48px;border-radius:12px;margin-top:8px;padding:12px}
        input{border:1px solid #a9afc6}button{border:0;background:#2859ee;color:white;font-weight:700;cursor:pointer;margin-top:18px}
        button.secondary{background:#eef1ff;color:#234ab8}button:disabled{opacity:.5;cursor:wait}button:focus-visible,input:focus-visible{outline:3px solid #69a1ff;outline-offset:2px}
        ""","text/css; charset=utf-8",Encoding.UTF8);
}
