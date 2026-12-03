import { Injectable, UnauthorizedException } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';

import { type Request } from 'express';
import { generators, Issuer } from 'openid-client';
import { WorkspaceActivationStatus } from 'twenty-shared/workspace';
import { type Repository } from 'typeorm';

import { AuthService } from 'src/engine/core-modules/auth/services/auth.service';
import { getSupabaseOidcConfiguration } from 'src/engine/core-modules/auth/supabase-oidc/get-supabase-oidc-configuration';
import { LoginTokenService } from 'src/engine/core-modules/auth/token/services/login-token.service';
import { InjectCacheStorage } from 'src/engine/core-modules/cache-storage/decorators/cache-storage.decorator';
import { CacheStorageService } from 'src/engine/core-modules/cache-storage/services/cache-storage.service';
import { CacheStorageNamespace } from 'src/engine/core-modules/cache-storage/types/cache-storage-namespace.enum';
import { TwentyConfigService } from 'src/engine/core-modules/twenty-config/twenty-config.service';
import { UserWorkspaceService } from 'src/engine/core-modules/user-workspace/user-workspace.service';
import { UserService } from 'src/engine/core-modules/user/services/user.service';
import { AuthProviderEnum } from 'src/engine/core-modules/workspace/types/workspace.type';
import { WorkspaceEntity } from 'src/engine/core-modules/workspace/workspace.entity';

export const SUPABASE_OIDC_ATTEMPT_TTL_MS = 10 * 60 * 1000;

type OidcAttempt = {
  codeVerifier: string;
  nonce: string;
};

type OidcConfiguration = NonNullable<
  ReturnType<typeof getSupabaseOidcConfiguration>
>;

@Injectable()
export class SupabaseOidcService {
  constructor(
    private readonly config: TwentyConfigService,
    private readonly authService: AuthService,
    private readonly loginTokenService: LoginTokenService,
    private readonly userService: UserService,
    private readonly userWorkspaceService: UserWorkspaceService,
    @InjectRepository(WorkspaceEntity)
    private readonly workspaceRepository: Repository<WorkspaceEntity>,
    @InjectCacheStorage(CacheStorageNamespace.EngineAuthSession)
    private readonly cacheStorage: CacheStorageService,
  ) {}

  async start() {
    const configuration = this.getConfiguration();
    const client = await this.getClient(configuration);
    const state = generators.state();
    const codeVerifier = generators.codeVerifier();
    const nonce = generators.nonce();

    await this.cacheStorage.set<OidcAttempt>(
      `supabase-oidc:attempt:${state}`,
      { codeVerifier, nonce },
      SUPABASE_OIDC_ATTEMPT_TTL_MS,
    );

    return {
      state,
      authorizationUrl: client.authorizationUrl({
        scope: 'openid',
        state,
        nonce,
        code_challenge: generators.codeChallenge(codeVerifier),
        code_challenge_method: 'S256',
      }),
    };
  }

  async complete(request: Request, state: string): Promise<string> {
    const configuration = this.getConfiguration();
    const attemptKey = `supabase-oidc:attempt:${state}`;
    const attempt = await this.cacheStorage.get<OidcAttempt>(attemptKey);

    if (
      !attempt ||
      !(await this.cacheStorage.setIfAbsent(
        `supabase-oidc:consumed:${state}`,
        true,
        SUPABASE_OIDC_ATTEMPT_TTL_MS,
      ))
    ) {
      throw new UnauthorizedException();
    }

    await this.cacheStorage.del(attemptKey);

    const client = await this.getClient(configuration);
    const tokens = await client.callback(
      configuration.redirectUri,
      client.callbackParams(request),
      {
        state,
        nonce: attempt.nonce,
        code_verifier: attempt.codeVerifier,
        response_type: 'code',
      },
    );
    const userId = configuration.linkedUsers.get(tokens.claims().sub);

    if (!userId) {
      throw new UnauthorizedException();
    }

    const [user, membership, workspace] = await Promise.all([
      this.userService.findUserById(userId),
      this.userWorkspaceService.checkUserWorkspaceExists(
        userId,
        configuration.workspaceId,
      ),
      this.workspaceRepository.findOneBy({
        id: configuration.workspaceId,
        activationStatus: WorkspaceActivationStatus.ACTIVE,
      }),
    ]);

    if (!user?.isEmailVerified || !membership || !workspace) {
      throw new UnauthorizedException();
    }

    const loginToken = await this.loginTokenService.generateLoginToken(
      user.email,
      workspace.id,
      AuthProviderEnum.Supabase,
      { linkedUserId: user.id },
    );

    return this.authService.computeRedirectURI({
      loginToken: loginToken.token,
      workspace,
    });
  }

  private getConfiguration(): OidcConfiguration {
    const configuration = getSupabaseOidcConfiguration(this.config);

    if (!configuration) {
      throw new UnauthorizedException();
    }

    return configuration;
  }

  private async getClient(configuration: OidcConfiguration) {
    const base = configuration.issuer;
    const discovery = await fetch(`${base}/.well-known/openid-configuration`, {
      redirect: 'error',
      signal: AbortSignal.timeout(5_000),
    });

    if (!discovery.ok) {
      throw new UnauthorizedException();
    }

    const metadata = (await discovery.json()) as Record<string, unknown>;

    if (
      metadata.issuer !== base ||
      metadata.authorization_endpoint !== `${base}/oauth/authorize` ||
      metadata.token_endpoint !== `${base}/oauth/token` ||
      metadata.jwks_uri !== `${base}/.well-known/jwks.json`
    ) {
      throw new UnauthorizedException();
    }

    const issuer = new Issuer({
      issuer: base,
      authorization_endpoint: metadata.authorization_endpoint,
      token_endpoint: metadata.token_endpoint,
      jwks_uri: metadata.jwks_uri,
    });

    return new issuer.Client({
      client_id: configuration.clientId,
      client_secret: configuration.clientSecret,
      token_endpoint_auth_method: 'client_secret_basic',
      id_token_signed_response_alg: configuration.signingAlgorithm,
      redirect_uris: [configuration.redirectUri],
      response_types: ['code'],
    });
  }
}
