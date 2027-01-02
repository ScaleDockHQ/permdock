import { lazy, Suspense, useSyncExternalStore } from "react";

import { ActionForm, field } from "./action-form.tsx";
import { bsb } from "./supabase/client.ts";

// Everything that imports PermDock sits behind this import, so the sign-in page loads none of it.
const Worlds = lazy(
  // oxlint-disable-next-line typescript/promise-function-async -- React.lazy takes the import promise itself
  () => import("./worlds.tsx"),
);

const credentials = (
  form: FormData,
): { readonly email: string; readonly password: string } => ({
  email: field(form, "email"),
  password: field(form, "password"),
});

async function signIn(form: FormData): Promise<string | undefined> {
  const { error } = await bsb.supabase.auth.signInWithPassword(
    credentials(form),
  );
  return error?.message;
}

export function App() {
  const auth = useSyncExternalStore(bsb.auth.subscribe, bsb.auth.current);
  if (auth.status === "loading") {
    return <p>Loading</p>;
  }
  const userId = auth.user?.id;
  if (userId === undefined) {
    return (
      <ActionForm action={signIn} label="Sign in">
        <label>
          Email <input name="email" type="email" required />
        </label>
        <label>
          Password <input name="password" type="password" required />
        </label>
      </ActionForm>
    );
  }
  return (
    <Suspense fallback={<p>Loading worlds</p>}>
      <Worlds key={userId} userId={userId} />
    </Suspense>
  );
}
