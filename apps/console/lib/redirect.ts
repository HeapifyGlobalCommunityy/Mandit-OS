/**
 * Where to go after login. Only a path on this origin is accepted. Backslashes and control
 * characters are refused because browsers read "/\host" and "/<tab>/host" as "//host".
 */
export function safeNext(next: string | null): string {
  return next && /^\/(?!\/)[^\\\u0000-\u001f]*$/.test(next) ? next : "/";
}
