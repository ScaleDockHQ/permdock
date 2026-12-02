import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

import { StepUpForm } from "../../../features/auth/step-up-form.tsx";

/**
 * Where an `insufficient-user-authentication` denial sends the caller: the
 * session holds the role, but the grant also needs `supabaseMfa()` (permdock
 * 0.40). Verifying a TOTP code raises the session to `aal2`. Olivia's demo
 * authenticator uses the secret `JBSWY3DPEHPK3PXP` (supabase/seed.sql).
 */
export default async function StepUpPage(
  props: PageProps<"/[locale]/step-up">,
) {
  const { next } = await props.searchParams;
  const target =
    typeof next === "string" && next.startsWith("/") && !next.startsWith("//")
      ? next
      : "/en";
  return (
    <main className="flex min-h-svh items-center justify-center p-6">
      <Card className="w-full max-w-sm" data-testid="step-up">
        <CardHeader>
          <CardTitle>Verify it is you</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <p className="text-muted-foreground text-sm">
            This action needs a session that completed two-factor
            authentication.
          </p>
          <StepUpForm next={target} />
        </CardContent>
      </Card>
    </main>
  );
}
