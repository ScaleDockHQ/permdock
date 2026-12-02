import type { Route } from "next";

import Link from "next/link";
import { locale } from "next/root-params";

import { Alert, AlertDescription, AlertTitle } from "@/components/reui/alert";

/**
 * `unauthorized()` from a route that needs a signed-in caller, or from a
 * PermDock denial with reason `insufficient-user-authentication`: the caller
 * holds the role, but the grant needs a stronger session (RFC 9470 answers that
 * with a 401 as well).
 */
export default async function Unauthorized() {
  const prefix = `/${await locale()}`;
  return (
    <main className="p-4" data-testid="unauthorized">
      <Alert>
        <AlertTitle>Sign in or verify to continue</AlertTitle>
        <AlertDescription>
          This needs a signed-in account. If you are signed in, it also needs
          two-factor authentication:{" "}
          <Link
            // SAFETY: `[locale]/step-up` is a page; the prefix is a root param.
            href={`${prefix}/step-up` as Route}
            className="underline underline-offset-4"
          >
            verify with your authenticator
          </Link>
          .
        </AlertDescription>
      </Alert>
    </main>
  );
}
