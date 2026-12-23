# CyberDefence AI dashboard sign-in\n\nThis is a recoverable Vite/React frontend for the dashboard email-link sign-in flow. It uses Supabase Auth `signInWithOtp`, displays sending and error states, and restores sessions from the callback URL.\n\nRequired Vercel environment variables:\n- `VITE_SUPABASE_URL` = `https://tkronsciequupvzcezue.supabase.co`\n- `VITE_SUPABASE_ANON_KEY` = Supabase publishable/anon key (never a service-role key)\n\nBuild: `npm run build`. Before production, configure the Supabase Auth SMTP provider and add the deployed dashboard URL to Auth URL Configuration / Redirect URLs. Test with an account before promoting.

CI validation is required before this draft is considered ready for deployment.


## Supabase Auth email delivery (separate from notification email)

A successful Resend notification test does not prove Supabase Auth magic-link delivery is configured. Supabase Auth has its own SMTP configuration.

Before testing:
1. In Supabase, open Authentication → Emails → SMTP Settings and enable custom SMTP.
2. For Resend SMTP, use host `smtp.resend.com`, port `465` (SSL) or `587` (STARTTLS), username `resend`, and the Resend API key as the SMTP password. Use a From address on a domain verified in Resend, such as `no-reply@cyberdefenceai.shop` only if that exact sending domain/address is verified.
3. Keep the SMTP password in Supabase Auth settings only. Never put it in this repository or Vercel frontend variables.
4. In Authentication → URL Configuration, set the Site URL to the dashboard's eventual production URL and add the exact preview and production callback URLs to the Redirect URLs allowlist.
5. Keep email confirmation enabled. Do not turn it off to bypass delivery failures.

Supabase Auth SMTP is a separate configuration from the existing Resend-backed application notification Edge Function. Supabase documents that its default mail service is restricted to organization members and has a very low send limit; custom SMTP is required for general user sign-in. See https://supabase.com/docs/guides/auth/auth-smtp.


## Connected dashboard preview

Verified preview URL (23 December 2026): https://cyber-defence-console-cbkexu3ad-frasermartin122-1704.vercel.app

The Vercel project `cyber-defence-console` must use `dashboard-build` as its root directory, Vite as the framework, `npm ci` as the install command, `npm run build` as the build command, and `dist` as the output directory. A deployment from the repository root can report READY while returning 404 because the dashboard app is nested under `dashboard-build`.

The preview is deployed separately from production. It authenticates with Supabase Auth and loads dashboard sections through the existing `security-console` Edge Function. Device registration produces a one-time pairing code; a supported device agent must still be installed and paired before it can check in. Quick Scan requests remain pending until an installed, connected agent claims them.

Before user acceptance testing, add the stable preview URL to Supabase Authentication → URL Configuration → Redirect URLs. The production Site URL and production dashboard must remain unchanged until the preview has passed sign-in, data-loading, device-pairing and real-device checks.


Cloud test mirror: shared Supabase security modules are mirrored at the repository root under `supabase/functions/_shared` so the production test scripts resolve the same relative imports as the source dashboard.
