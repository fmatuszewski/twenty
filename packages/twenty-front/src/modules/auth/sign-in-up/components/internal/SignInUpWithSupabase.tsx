import { SignInUpSeparator } from '@/auth/sign-in-up/components/internal/SignInUpSeparator';
import { Trans } from '@lingui/react/macro';
import { MainButton } from 'twenty-ui/components/input';
import { REACT_APP_SERVER_BASE_URL } from '~/config';

export const SignInUpWithSupabase = () => (
  <>
    <MainButton
      fullWidth
      variant="solid"
      onClick={() =>
        window.location.assign(`${REACT_APP_SERVER_BASE_URL}/auth/supabase`)
      }
    >
      <Trans>Continue with VibeMixer</Trans>
    </MainButton>
    <SignInUpSeparator />
  </>
);
