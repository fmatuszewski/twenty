import { isUUID } from 'class-validator';
import { isPlainObject, parseJson } from 'twenty-shared/utils';

import { type TwentyConfigService } from 'src/engine/core-modules/twenty-config/twenty-config.service';

const SUPABASE_ISSUER_PATTERN =
  /^https:\/\/[a-z0-9]{20}\.supabase\.co\/auth\/v1$/;

export const getSupabaseOidcConfiguration = (config: TwentyConfigService) => {
  if (
    !config.get('AUTH_SUPABASE_OIDC_ENABLED') ||
    config.get('IS_MULTIWORKSPACE_ENABLED')
  ) {
    return undefined;
  }

  const issuer = config.get('AUTH_SUPABASE_OIDC_ISSUER');
  const clientId = config.get('AUTH_SUPABASE_OIDC_CLIENT_ID');
  const clientSecret = config.get('AUTH_SUPABASE_OIDC_CLIENT_SECRET');
  const workspaceId = config.get('AUTH_SUPABASE_OIDC_WORKSPACE_ID');
  const userLinks = parseJson<unknown>(
    config.get('AUTH_SUPABASE_OIDC_USER_LINKS'),
  );
  const serverUrl = config.get('SERVER_URL');

  if (
    !issuer ||
    !SUPABASE_ISSUER_PATTERN.test(issuer) ||
    !clientId ||
    !isUUID(clientId) ||
    !clientSecret ||
    !workspaceId ||
    !isUUID(workspaceId) ||
    !isPlainObject(userLinks) ||
    !URL.canParse(serverUrl) ||
    new URL(serverUrl).protocol !== 'https:'
  ) {
    return undefined;
  }

  const linkedUsers = new Map<string, string>();

  for (const [subject, userId] of Object.entries(userLinks)) {
    if (!isUUID(subject) || typeof userId !== 'string' || !isUUID(userId)) {
      return undefined;
    }

    linkedUsers.set(subject, userId);
  }

  if (linkedUsers.size === 0) {
    return undefined;
  }

  return {
    issuer,
    clientId,
    clientSecret,
    workspaceId,
    linkedUsers,
    signingAlgorithm: config.get('AUTH_SUPABASE_OIDC_SIGNING_ALGORITHM'),
    redirectUri: new URL('/auth/supabase/callback', serverUrl).href,
  };
};
