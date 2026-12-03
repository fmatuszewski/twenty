import {
  Controller,
  Get,
  Req,
  Res,
  UnauthorizedException,
  UseGuards,
} from '@nestjs/common';

import { type CookieOptions, type Request, type Response } from 'express';
import { ApiPath } from 'twenty-shared/types';

import {
  SUPABASE_OIDC_ATTEMPT_TTL_MS,
  SupabaseOidcService,
} from 'src/engine/core-modules/auth/supabase-oidc/supabase-oidc.service';
import { NoPermissionGuard } from 'src/engine/guards/no-permission.guard';
import { PublicEndpointGuard } from 'src/engine/guards/public-endpoint.guard';

const STATE_COOKIE = '__Host-twenty-supabase-oidc';
const STATE_COOKIE_OPTIONS: CookieOptions = {
  path: '/',
  httpOnly: true,
  secure: true,
  sameSite: 'lax',
};

@Controller(`${ApiPath.Auth}/supabase`)
@UseGuards(PublicEndpointGuard, NoPermissionGuard)
export class SupabaseOidcController {
  constructor(private readonly supabaseOidcService: SupabaseOidcService) {}

  @Get()
  async start(@Res() response: Response) {
    response.setHeader('Cache-Control', 'no-store');
    response.setHeader('Referrer-Policy', 'no-referrer');

    try {
      const { state, authorizationUrl } =
        await this.supabaseOidcService.start();

      response.cookie(STATE_COOKIE, state, {
        ...STATE_COOKIE_OPTIONS,
        maxAge: SUPABASE_OIDC_ATTEMPT_TTL_MS,
      });

      return response.redirect(authorizationUrl);
    } catch {
      throw new UnauthorizedException('VibeMixer sign-in is unavailable.');
    }
  }

  @Get('callback')
  async callback(@Req() request: Request, @Res() response: Response) {
    response.setHeader('Cache-Control', 'no-store');
    response.setHeader('Referrer-Policy', 'no-referrer');

    const state = request.query.state;

    if (
      typeof state !== 'string' ||
      !/^[A-Za-z0-9_-]{43}$/.test(state) ||
      !request.headers.cookie
        ?.split(/;\s*/)
        .includes(`${STATE_COOKIE}=${state}`)
    ) {
      throw new UnauthorizedException('Start a new VibeMixer sign-in.');
    }

    response.clearCookie(STATE_COOKIE, STATE_COOKIE_OPTIONS);

    try {
      return response.redirect(
        await this.supabaseOidcService.complete(request, state),
      );
    } catch {
      throw new UnauthorizedException(
        'VibeMixer sign-in failed. Try again or use your Twenty credentials.',
      );
    }
  }
}
