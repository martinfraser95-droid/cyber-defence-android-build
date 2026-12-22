const hashParams = new URLSearchParams(window.location.hash.replace(/^#/, ""));
const queryParams = new URLSearchParams(window.location.search);
const containsAuthCallback =
  hashParams.has("access_token") ||
  hashParams.has("refresh_token") ||
  hashParams.has("error") ||
  hashParams.has("error_description") ||
  queryParams.has("code") ||
  queryParams.has("token_hash") ||
  queryParams.has("error") ||
  queryParams.has("error_description");

if (containsAuthCallback) {
  const destination = new URL("/dashboard/", window.location.origin);
  destination.hash = window.location.hash;
  destination.search = window.location.search;
  window.location.replace(destination.toString());
}
