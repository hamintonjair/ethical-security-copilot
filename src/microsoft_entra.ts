import { randomBytes } from "node:crypto";
import type { Store } from "./store.js";

// A diferencia de Google (que valida el id_token con su propio endpoint tokeninfo), Microsoft no ofrece
// un endpoint público de verificación de firma. En vez de implementar verificación de JWT con JWKS aquí,
// se usa el propio access_token contra Microsoft Graph: si el token fuera inválido o de otro tenant,
// Graph lo rechaza (401) antes de que este código confíe en ningún dato. Así la verificación la hace
// siempre el servidor de recursos (Graph), nunca una comprobación local de firma.
const SCOPE = "openid email offline_access https://graph.microsoft.com/AuditLog.Read.All https://graph.microsoft.com/User.Read";

export interface MicrosoftEntraEnv {
  clientId?: string;
  clientSecret?: string;
  redirectUri?: string;
  tenantId?: string;
}

export const microsoftEntraConfigured = (env: MicrosoftEntraEnv) => !!(env.clientId && env.clientSecret && env.redirectUri && env.tenantId);

export async function microsoftEntraAuthorizationUrl(store: Store, env: MicrosoftEntraEnv, actor: string) {
  if (!microsoftEntraConfigured(env)) throw new Error("Falta configurar el cliente OAuth de Microsoft Entra ID en el servidor.");
  const state = randomBytes(32).toString("base64url");
  await store.createMicrosoftEntraOAuthState(state, actor);
  const url = new URL(`https://login.microsoftonline.com/${env.tenantId}/oauth2/v2.0/authorize`);
  url.search = new URLSearchParams({
    client_id: env.clientId!, redirect_uri: env.redirectUri!, response_type: "code",
    scope: SCOPE, response_mode: "query", prompt: "consent", state,
  }).toString();
  return url.toString();
}

export async function completeMicrosoftEntraAuthorization(store: Store, env: MicrosoftEntraEnv, input: { code?: string; state?: string; error?: string; errorDescription?: string }) {
  if (!microsoftEntraConfigured(env)) throw new Error("La conexión de Microsoft Entra ID no está configurada en el servidor.");
  if (input.error) throw new Error(`Microsoft canceló la autorización${input.errorDescription ? `: ${input.errorDescription.slice(0, 200)}` : "."}`);
  if (!input.code || !input.state) throw new Error("La respuesta de Microsoft no está completa.");
  const actor = await store.consumeMicrosoftEntraOAuthState(input.state);
  if (!actor) throw new Error("La autorización venció o ya fue utilizada. Vuelve a intentarlo desde Configuración.");

  const tokenResponse = await fetch(`https://login.microsoftonline.com/${env.tenantId}/oauth2/v2.0/token`, {
    method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ code: input.code, client_id: env.clientId!, client_secret: env.clientSecret!, redirect_uri: env.redirectUri!, grant_type: "authorization_code", scope: SCOPE }),
    signal: AbortSignal.timeout(15_000),
  });
  const token = await tokenResponse.json() as { access_token?: string; refresh_token?: string; error?: string; error_description?: string };
  if (!tokenResponse.ok || !token.access_token || !token.refresh_token) throw new Error("Microsoft no entregó un permiso renovable. Revisa el consentimiento del administrador e inténtalo de nuevo.");

  // Graph verifica el access_token por nosotros: si no es válido para este tenant/app, responde 401/403.
  const meResponse = await fetch("https://graph.microsoft.com/v1.0/me?$select=userPrincipalName,mail", { headers: { authorization: `Bearer ${token.access_token}` }, signal: AbortSignal.timeout(10_000) });
  const me = await meResponse.json() as { userPrincipalName?: string; mail?: string; error?: { message?: string } };
  if (!meResponse.ok || !me.userPrincipalName) {
    await revokeMicrosoftTokenBestEffort();
    throw new Error("No se pudo confirmar la identidad en Microsoft Graph. Autoriza con una cuenta administradora de Microsoft Entra ID de tu organización.");
  }
  const orgResponse = await fetch("https://graph.microsoft.com/v1.0/organization?$select=id,verifiedDomains", { headers: { authorization: `Bearer ${token.access_token}` }, signal: AbortSignal.timeout(10_000) });
  const org = await orgResponse.json() as { value?: Array<{ id?: string }> };
  if (!orgResponse.ok || org.value?.[0]?.id !== env.tenantId) {
    throw new Error("La cuenta autorizada pertenece a un tenant distinto del configurado en el servidor. Conéctate con una cuenta del mismo tenant de Microsoft Entra ID.");
  }
  await store.saveMicrosoftEntraConnection(me.userPrincipalName, token.refresh_token, actor);
}

async function getAccessToken(refreshToken: string, env: MicrosoftEntraEnv) {
  const response = await fetch(`https://login.microsoftonline.com/${env.tenantId}/oauth2/v2.0/token`, {
    method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ client_id: env.clientId!, client_secret: env.clientSecret!, refresh_token: refreshToken, grant_type: "refresh_token", scope: SCOPE }),
    signal: AbortSignal.timeout(15_000),
  });
  const result = await response.json() as { access_token?: string; error?: string };
  if (!response.ok || !result.access_token) throw new Error(result.error === "invalid_grant" ? "La autorización de Microsoft venció o fue revocada. Desconecta y vuelve a conectar la cuenta." : "No se pudo renovar la autorización de Microsoft.");
  return result.access_token;
}

export async function syncMicrosoftEntraSignInLogs(store: Store, env: MicrosoftEntraEnv) {
  if (!microsoftEntraConfigured(env)) throw new Error("La conexión de Microsoft Entra ID no está configurada en el servidor.");
  const connection = await store.getMicrosoftEntraCredentials();
  if (!connection) throw new Error("Conecta primero una cuenta administradora de Microsoft Entra ID.");
  const accessToken = await getAccessToken(connection.refreshToken, env);
  const since = new Date(Date.now() - 7 * 24 * 60 * 60_000).toISOString();
  const url = new URL("https://graph.microsoft.com/v1.0/auditLogs/signIns");
  url.search = new URLSearchParams({ $filter: `createdDateTime ge ${since}`, $top: "500" }).toString();
  const response = await fetch(url, { headers: { authorization: `Bearer ${accessToken}` }, signal: AbortSignal.timeout(20_000) });
  const data = await response.json() as { value?: SignIn[]; error?: { code?: string; message?: string } };
  if (!response.ok) {
    const detail = (data.error?.message ?? "").replace(/[\r\n]+/g, " ").slice(0, 240);
    if (response.status === 401) throw new Error(`Microsoft Graph devolvió 401${detail ? `: ${detail}` : ""}. La autorización guardada no sirve para esta consulta; desconecta y vuelve a conectar la cuenta administradora.`);
    if (response.status === 403) throw new Error(`Microsoft Graph rechazó la consulta (403)${detail ? `: ${detail}` : ""}. Los registros de inicio de sesión (auditLogs/signIns) requieren Microsoft Entra ID P1/P2 y el rol de administrador de informes o superior; confirma la licencia y el rol de la cuenta.`);
    throw new Error(`Microsoft Graph devolvió ${response.status}${data.error?.code ? ` (${data.error.code})` : ""}${detail ? `: ${detail}` : "."}`);
  }
  try {
    const count = await store.ingestMicrosoftEntraSignIns(connection.integrationId, data.value ?? []);
    await store.markMicrosoftEntraSync(connection.integrationId, null);
    return { received: count, scanned: data.value?.length ?? 0, account: connection.upn };
  } catch (e) {
    await store.markMicrosoftEntraSync(connection.integrationId, "No se pudieron guardar los eventos importados.");
    throw e;
  }
}

export async function disconnectMicrosoftEntra(store: Store) {
  await store.deleteMicrosoftEntraConnection();
}

async function revokeMicrosoftTokenBestEffort() {
  // Microsoft no ofrece un endpoint de revocación de refresh token equivalente al de Google; el acceso
  // se corta cambiando el consentimiento desde el admin center, o simplemente no se guarda la credencial.
}

interface SignIn {
  id?: string; createdDateTime?: string; userPrincipalName?: string; userDisplayName?: string;
  ipAddress?: string; appDisplayName?: string; clientAppUsed?: string; riskLevelDuringSignIn?: string; riskState?: string;
  status?: { errorCode?: number; failureReason?: string; additionalDetails?: string };
  location?: { city?: string; countryOrRegion?: string };
}
