-- REVIEW CANDIDATE ONLY. Run as schema owner strictly on Neon YSuper/dev/ysuper
-- only after explicit scope approval and isolated CI. No role creation.
GRANT SELECT ON public."MiniAppSsoGrants" TO ysuper_runtime;
GRANT INSERT ("CodeDigest","UserId","SessionId","ParentGrantId","ParentStampHash","Challenge","State","Nonce","CodeIssuedAt","CodeExpiresAt") ON public."MiniAppSsoGrants" TO ysuper_runtime;
GRANT UPDATE ("ConsumedAt","LeaseDigest","LeaseExpiresAt","RevokedAt") ON public."MiniAppSsoGrants" TO ysuper_runtime;
