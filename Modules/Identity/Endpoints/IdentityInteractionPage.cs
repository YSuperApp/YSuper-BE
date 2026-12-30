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
          </form><nav aria-label="Hỗ trợ đăng nhập"><a href="/identity/account?flow=register">Tạo tài khoản</a><a href="/identity/account?flow=verify">Xác minh email</a><a href="/identity/account?flow=recovery">Quên mật khẩu?</a></nav><noscript>Vui lòng bật JavaScript để thực hiện đăng nhập an toàn.</noscript>
          """,true),"text/html; charset=utf-8",Encoding.UTF8);
    }
    // Separate account page, no authorization request parameters are copied or accepted.
    // Returning to the canonical frontend profile requires a fresh BFF authorization transaction.
    public static IResult Account(HttpContext http,Uri callback)
    {
        Headers(http);
        var profile=E(callback.GetLeftPart(UriPartial.Authority)+"/profile");
        // Presentation-only flow selector. Never copy query values into forms or redirect targets.
        var requested=http.Request.Query["flow"];
        var flow=requested.Count==1 && (requested[0] is "verify" or "recovery") ? requested[0] : "register";
        var registerOpen=flow=="register"?" open":"";
        var verifyOpen=flow=="verify"?" open":"";
        var recoveryOpen=flow=="recovery"?" open":"";
        var body=$"""
          <p>Dành riêng cho tài khoản DEV được cấp quyền. Mã xác minh và khôi phục chỉ nhận qua hộp thư thử nghiệm riêng của dự án.</p>
          <nav aria-label="Tài khoản"><a href="/identity/account?flow=register">Tạo tài khoản</a><a href="/identity/account?flow=verify">Xác minh email</a><a href="/identity/account?flow=recovery">Quên mật khẩu</a></nav>
          <details id="register-panel"{registerOpen}><summary>Đăng ký</summary>
          <form id="register" method="post" action="/identity/register"><fieldset disabled>
          <label for="register-name">Tên hiển thị</label><input id="register-name" name="displayName" maxlength="80" autocomplete="name" required>
          <label for="register-email">Email thử nghiệm</label><input id="register-email" name="email" type="email" maxlength="254" autocomplete="username" required>
          <label for="register-password">Mật khẩu (ít nhất {IdentityFoundation.MinimumPasswordLength} ký tự)</label><input id="register-password" name="password" type="password" minlength="{IdentityFoundation.MinimumPasswordLength}" maxlength="256" autocomplete="new-password" required>
          <button type="submit">Tạo tài khoản</button></fieldset><p role="status" aria-live="polite"></p></form></details>
          <details id="verify-panel"{verifyOpen}><summary>Xác minh email</summary>
          <form id="verify" method="post" action="/identity/verify"><fieldset disabled>
          <label for="verify-id">Mã giao dịch xác minh</label><input id="verify-id" name="challengeId" maxlength="36" autocomplete="off" required>
          <label for="verify-secret">Mã xác minh riêng</label><input id="verify-secret" name="secret" type="password" maxlength="256" autocomplete="one-time-code" required>
          <label for="verify-password">Mật khẩu đã đăng ký</label><input id="verify-password" name="password" type="password" maxlength="256" autocomplete="current-password" required>
          <button type="submit">Xác minh</button></fieldset><p role="status" aria-live="polite"></p></form>
          <form id="resend" method="post" action="/identity/resend"><fieldset disabled>
          <label for="resend-email">Email thử nghiệm</label><input id="resend-email" name="email" type="email" maxlength="254" autocomplete="username" required>
          <button class="secondary" type="submit">Yêu cầu gửi lại mã</button></fieldset><p role="status" aria-live="polite"></p></form></details>
          <details id="recovery-panel"{recoveryOpen}><summary>Quên mật khẩu</summary>
          <form id="recovery" method="post" action="/identity/recovery"><fieldset disabled>
          <label for="recovery-email">Email thử nghiệm</label><input id="recovery-email" name="email" type="email" maxlength="254" autocomplete="username" required>
          <button type="submit">Yêu cầu mã khôi phục</button></fieldset><p role="status" aria-live="polite"></p></form>
          <form id="reset" method="post" action="/identity/reset"><fieldset disabled>
          <label for="reset-id">Mã giao dịch khôi phục</label><input id="reset-id" name="challengeId" maxlength="36" autocomplete="off" required>
          <label for="reset-secret">Mã khôi phục riêng</label><input id="reset-secret" name="secret" type="password" maxlength="256" autocomplete="one-time-code" required>
          <label for="reset-password">Mật khẩu mới (ít nhất {IdentityFoundation.MinimumPasswordLength} ký tự)</label><input id="reset-password" name="password" type="password" minlength="{IdentityFoundation.MinimumPasswordLength}" maxlength="256" autocomplete="new-password" required>
          <button type="submit">Đặt lại mật khẩu</button></fieldset><p role="status" aria-live="polite"></p></form></details>
          <p><a href="{profile}">Quay về hồ sơ YSuper để bắt đầu đăng nhập mới</a></p>
          <noscript>Cần bật JavaScript để sử dụng biểu mẫu bảo mật. Không có dữ liệu nào được gửi.</noscript>
          """;
        return Results.Content(Layout("Tài khoản YSuper DEV",body,false,true),"text/html; charset=utf-8",Encoding.UTF8);
    }
    public static IResult AccountScript()=>Results.Content("""
        (() => {
          'use strict';
          const operations = [
            ['register', ['email','password','displayName'], 202, 'Yêu cầu được tiếp nhận. Nếu đủ điều kiện, kiểm tra hộp thư thử nghiệm riêng rồi xác minh.'],
            ['verify', ['challengeId','secret','password'], 204, 'Đã xác minh. Quay về hồ sơ để bắt đầu đăng nhập mới.'],
            ['resend', ['email'], 202, 'Yêu cầu được tiếp nhận. Nếu đủ điều kiện, mã sẽ xuất hiện trong hộp thư thử nghiệm riêng.'],
            ['recovery', ['email'], 202, 'Yêu cầu được tiếp nhận. Nếu đủ điều kiện, kiểm tra hộp thư thử nghiệm riêng.'],
            ['reset', ['challengeId','secret','password'], 204, 'Đã đặt lại mật khẩu. Quay về hồ sơ để đăng nhập mới.']
          ];
          let busy = false;
          for (const [id, fields, expected, success] of operations) {
            const form = document.getElementById(id), fieldset = form?.querySelector('fieldset'), status = form?.querySelector('[role=status]');
            if (!form || !fieldset || !status) continue;
            form.addEventListener('submit', async event => {
              event.preventDefault();
              if (busy) return;
              busy = true; fieldset.disabled = true; status.textContent = 'Đang xử lý…';
              const payload = Object.fromEntries(fields.map(name => [name, form.elements[name].value]));
              try {
                const csrf = await fetch('/identity/csrf', {cache:'no-store',credentials:'same-origin',redirect:'error'});
                if (!csrf.ok) throw new Error();
                const data = await csrf.json();
                if (typeof data.csrf !== 'string' || !data.csrf) throw new Error();
                const response = await fetch('/identity/' + id, {method:'POST',cache:'no-store',credentials:'same-origin',redirect:'error',
                  headers:{'Content-Type':'application/json','X-CSRF-TOKEN':data.csrf},body:JSON.stringify(payload)});
                status.textContent = response.status === expected ? success : response.status === 429 ? 'Vui lòng chờ trước khi thử lại.' : 'Không thể hoàn tất. Kiểm tra thông tin, mã hoặc thời hạn.';
                if (response.status === expected) form.reset();
              } catch { status.textContent = 'Không thể xác nhận kết quả. Kiểm tra trạng thái trước khi thử lại.'; }
              finally {
                for (const key of ['secret','password','challengeId']) {
                  if (fields.includes(key)) { form.elements[key].value = ''; delete payload[key]; }
                }
                busy = false; fieldset.disabled = false;
              }
            });
            fieldset.disabled = false;
          }
          // Avoid restoring private codes via history navigation or bfcache.
          window.addEventListener('pagehide', () => {
            for (const form of document.forms) for (const key of ['secret','password','challengeId'])
              if (form.elements[key]) form.elements[key].value = '';
          });
        })();
        ""","text/javascript; charset=utf-8",Encoding.UTF8);
    public static IResult Consent(HttpContext http,OpenIddictRequest oidc,string csrf,string proof)
    {
        Headers(http, new Uri(oidc.RedirectUri!).GetLeftPart(UriPartial.Authority));
        // A native same-origin POST under no-referrer sends Origin: null in browsers.
        // Keep the exact Origin and antiforgery checks; send only an HTTPS origin, never path/query.
        http.Response.Headers["Referrer-Policy"]="strict-origin";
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
    private static string Layout(string title,string body,bool script,bool accountScript=false)=>$"""
        <!doctype html><html lang="vi"><head><meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>{E(title)} | YSuper</title><link rel="stylesheet" href="/identity/interaction.css">
        {(script?"<script src=\"/identity/interaction.js\" defer></script>":accountScript?"<script src=\"/identity/account.js\" defer></script>":"")}</head>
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
        *{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:clamp(12px,4vw,28px);background:linear-gradient(145deg,#eaf0ff,#f4edff 55%,#f7f8ff)}
        main{background:#fff;border-radius:24px;padding:clamp(18px,5vw,40px);width:min(100%,480px);min-width:0;box-shadow:0 12px 50px #202a6218;border:1px solid #e5e8f6}
        .brand{font-size:25px;font-weight:850;letter-spacing:-.7px;color:#0754ff}h1{font-size:clamp(1.4rem,5vw,1.75rem);margin:18px 0 8px}p,li{line-height:1.6;color:#4c5270}
        label{display:block;font-weight:650;margin-top:16px}input,button{font:inherit;width:100%;min-height:48px;border-radius:12px;margin-top:8px;padding:12px}
        input{border:1px solid #a9afc6}button{border:0;background:#2859ee;color:white;font-weight:700;cursor:pointer;margin-top:18px}
        fieldset{padding:0;margin:0;border:0;min-width:0}details{border-top:1px solid #e3e7f4;padding:14px 0}summary{font-weight:700;cursor:pointer;min-height:44px;display:list-item;padding:10px 0}a{color:#234ab8;text-underline-offset:3px}nav{display:flex;flex-wrap:wrap;gap:6px 12px;margin:12px 0 18px}nav a{display:inline-flex;align-items:center;min-height:44px;font-size:.875rem;font-weight:650}p[role=status]{min-height:1.3em;overflow-wrap:anywhere}button.secondary{background:#eef1ff;color:#234ab8}button:disabled{opacity:.5;cursor:wait}button:focus-visible,input:focus-visible,a:focus-visible,summary:focus-visible{outline:3px solid #69a1ff;outline-offset:2px}
        ""","text/css; charset=utf-8",Encoding.UTF8);
}
