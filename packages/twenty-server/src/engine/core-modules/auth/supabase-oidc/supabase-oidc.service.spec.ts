import { UnauthorizedException } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { getRepositoryToken } from '@nestjs/typeorm';

import { type Request } from 'express';
import { WorkspaceActivationStatus } from 'twenty-shared/workspace';

import { AuthService } from 'src/engine/core-modules/auth/services/auth.service';
import { SupabaseOidcService } from 'src/engine/core-modules/auth/supabase-oidc/supabase-oidc.service';
import { LoginTokenService } from 'src/engine/core-modules/auth/token/services/login-token.service';
import { CacheStorageNamespace } from 'src/engine/core-modules/cache-storage/types/cache-storage-namespace.enum';
import { TwentyConfigService } from 'src/engine/core-modules/twenty-config/twenty-config.service';
import { UserWorkspaceService } from 'src/engine/core-modules/user-workspace/user-workspace.service';
import { UserService } from 'src/engine/core-modules/user/services/user.service';
import { AuthProviderEnum } from 'src/engine/core-modules/workspace/types/workspace.type';
import { WorkspaceEntity } from 'src/engine/core-modules/workspace/workspace.entity';

const mockCallback = jest.fn();
const mockAuthorizationUrl = jest.fn();

jest.mock('openid-client', () => ({
  ...jest.requireActual<typeof import('openid-client')>('openid-client'),
  Issuer: class {
    Client = class {
      authorizationUrl = mockAuthorizationUrl;
      callback = mockCallback;
      callbackParams = () => ({ code: 'code' });
    };
  },
}));

const ISSUER = 'https://abcdefghijklmnopqrst.supabase.co/auth/v1';
const SUBJECT = '1c6b7afe-95fe-44cf-b39f-b6762532b350';
const USER_ID = '448d41fb-8c4e-4a2e-baa0-ca76577a279d';
const WORKSPACE_ID = 'da7ca62b-9710-4ffe-aa01-c1068047bc4c';
const CLIENT_ID = '8a49222e-56c5-4947-bfeb-e056fb1544cd';
const CALLBACK = 'https://crm.example.com/auth/supabase/callback';
const REQUEST = {} as Request;

describe('SupabaseOidcService', () => {
  let service: SupabaseOidcService;

  const cache = {
    get: jest.fn(),
    set: jest.fn(),
    setIfAbsent: jest.fn(),
    del: jest.fn(),
  };
  const membership = { checkUserWorkspaceExists: jest.fn() };
  const findUserById = jest.fn();
  const generateLoginToken = jest.fn();
  const config = new Map<string, unknown>();
  const computeRedirectURI = jest.fn();
  const findOneBy = jest.fn();

  beforeEach(async () => {
    jest.resetAllMocks();

    config.clear();
    config.set('AUTH_SUPABASE_OIDC_ENABLED', true);
    config.set('AUTH_SUPABASE_OIDC_ISSUER', ISSUER);
    config.set('AUTH_SUPABASE_OIDC_CLIENT_ID', CLIENT_ID);
    config.set('AUTH_SUPABASE_OIDC_CLIENT_SECRET', 'test-client-secret');
    config.set('AUTH_SUPABASE_OIDC_WORKSPACE_ID', WORKSPACE_ID);
    config.set(
      'AUTH_SUPABASE_OIDC_USER_LINKS',
      JSON.stringify({ [SUBJECT]: USER_ID }),
    );
    config.set('AUTH_SUPABASE_OIDC_SIGNING_ALGORITHM', 'ES256');
    config.set('SERVER_URL', 'https://crm.example.com');

    jest.spyOn(globalThis, 'fetch').mockResolvedValue(
      Response.json({
        issuer: ISSUER,
        authorization_endpoint: `${ISSUER}/oauth/authorize`,
        token_endpoint: `${ISSUER}/oauth/token`,
        jwks_uri: `${ISSUER}/.well-known/jwks.json`,
      }),
    );
    mockCallback.mockResolvedValue({ claims: () => ({ sub: SUBJECT }) });
    cache.get.mockResolvedValue({ codeVerifier: 'verifier', nonce: 'nonce' });
    cache.setIfAbsent.mockResolvedValue(true);
    findUserById.mockResolvedValue({
      id: USER_ID,
      email: 'member@example.com',
      isEmailVerified: true,
    });
    membership.checkUserWorkspaceExists.mockResolvedValue({ id: 'membership' });
    findOneBy.mockResolvedValue({ id: WORKSPACE_ID });
    generateLoginToken.mockResolvedValue({ token: 'twenty-login-token' });
    computeRedirectURI.mockReturnValue('https://crm.example.com/verify');

    const moduleRef = await Test.createTestingModule({
      providers: [
        SupabaseOidcService,
        {
          provide: TwentyConfigService,
          useValue: { get: (key: string) => config.get(key) },
        },
        { provide: AuthService, useValue: { computeRedirectURI } },
        { provide: LoginTokenService, useValue: { generateLoginToken } },
        { provide: UserService, useValue: { findUserById } },
        { provide: UserWorkspaceService, useValue: membership },
        {
          provide: getRepositoryToken(WorkspaceEntity),
          useValue: { findOneBy },
        },
        { provide: CacheStorageNamespace.EngineAuthSession, useValue: cache },
      ],
    }).compile();

    service = moduleRef.get(SupabaseOidcService);
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  it('starts an OIDC authorization with state, nonce and S256 PKCE', async () => {
    const { state } = await service.start();

    expect(state).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(cache.set).toHaveBeenCalledWith(
      `supabase-oidc:attempt:${state}`,
      {
        codeVerifier: expect.any(String),
        nonce: expect.any(String),
      },
      600_000,
    );
    expect(mockAuthorizationUrl).toHaveBeenCalledWith({
      scope: 'openid',
      state,
      nonce: expect.any(String),
      code_challenge: expect.any(String),
      code_challenge_method: 'S256',
    });
  });

  it('exchanges a validated linked identity for a workspace login token', async () => {
    await expect(service.complete(REQUEST, 'state')).resolves.toBe(
      'https://crm.example.com/verify',
    );

    expect(mockCallback).toHaveBeenCalledWith(
      CALLBACK,
      { code: 'code' },
      {
        state: 'state',
        nonce: 'nonce',
        code_verifier: 'verifier',
        response_type: 'code',
      },
    );
    expect(findUserById).toHaveBeenCalledWith(USER_ID);
    expect(findOneBy).toHaveBeenCalledWith({
      id: WORKSPACE_ID,
      activationStatus: WorkspaceActivationStatus.ACTIVE,
    });
    expect(generateLoginToken).toHaveBeenCalledWith(
      'member@example.com',
      WORKSPACE_ID,
      AuthProviderEnum.Supabase,
      { linkedUserId: USER_ID },
    );
  });

  it('rejects a replay before exchanging another code', async () => {
    cache.setIfAbsent.mockResolvedValue(false);

    await expect(service.complete(REQUEST, 'state')).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
    expect(mockCallback).not.toHaveBeenCalled();
  });

  it('rejects a matching email for an unlinked Supabase subject', async () => {
    mockCallback.mockResolvedValue({
      claims: () => ({ sub: USER_ID, email: 'member@example.com' }),
    });

    await expect(service.complete(REQUEST, 'state')).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
    expect(findUserById).not.toHaveBeenCalled();
    expect(generateLoginToken).not.toHaveBeenCalled();
  });

  it('rejects a linked account whose workspace membership was removed', async () => {
    membership.checkUserWorkspaceExists.mockResolvedValue(null);

    await expect(service.complete(REQUEST, 'state')).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
    expect(generateLoginToken).not.toHaveBeenCalled();
  });

  it('rejects disabled configuration before contacting Supabase', async () => {
    config.set('AUTH_SUPABASE_OIDC_ENABLED', false);

    await expect(service.start()).rejects.toBeInstanceOf(UnauthorizedException);
    expect(globalThis.fetch).not.toHaveBeenCalled();
  });
});
