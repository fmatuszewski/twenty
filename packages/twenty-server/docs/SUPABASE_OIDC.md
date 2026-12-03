# Supabase sign-in for the VibeMixer fork

This sign-in method is for a single-workspace Twenty deployment with a hosted Supabase issuer and a public HTTPS Twenty URL. Existing members can keep using password sign-in according to the workspace's authentication settings.

## Supabase

In **Authentication → OAuth Apps**, create a confidential client for Twenty with **HTTP Basic** (`client_secret_basic`) and PKCE. Register the exact callback, for example `https://crm.vibemixer.app/auth/supabase/callback`. Use a project with an asymmetric signing key and a working OAuth consent page. The current VibeMixer project uses ES256.

## Twenty

Forward these variables to the **Twenty server** container. Keep the client secret and account mappings in the deployment environment.

```dotenv
AUTH_SUPABASE_OIDC_ENABLED=true
AUTH_SUPABASE_OIDC_ISSUER=https://your-project-reference.supabase.co/auth/v1
AUTH_SUPABASE_OIDC_CLIENT_ID=<twenty-oauth-client-uuid>
AUTH_SUPABASE_OIDC_CLIENT_SECRET=<twenty-oauth-client-secret>
AUTH_SUPABASE_OIDC_WORKSPACE_ID=<twenty-workspace-uuid>
AUTH_SUPABASE_OIDC_USER_LINKS={"<supabase-user-uuid>":"<twenty-user-uuid>"}
AUTH_SUPABASE_OIDC_SIGNING_ALGORITHM=ES256
```

Use the **Supabase Auth user ID** as the mapping key and the **Twenty user ID** as the value. Confirm that both records belong to the same person before adding the link. The Twenty user must be verified and already belong to the configured active workspace. This flow uses Twenty's usual login-token redemption, role and MFA checks.

`SERVER_URL` supplies the exact callback origin. With incomplete settings or multi-workspace mode, the sign-in button stays hidden. To disable the provider, set `AUTH_SUPABASE_OIDC_ENABLED=false` and redeploy. Existing Twenty sessions follow the normal Twenty session lifecycle.
