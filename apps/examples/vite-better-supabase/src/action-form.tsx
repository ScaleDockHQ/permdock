import type { ReactNode } from "react";

import { useState } from "react";

/** The text of a form field, or an empty string. */
export function field(form: FormData, name: string): string {
  const value = form.get(name);
  return typeof value === "string" ? value : "";
}

/**
 * A form around one action. The action answers the error to show, or nothing.
 * It hides no failure: the database may refuse what the page still offered.
 */
export function ActionForm(props: {
  readonly action: (form: FormData) => Promise<string | undefined>;
  readonly label: string;
  readonly children?: ReactNode;
}) {
  const [message, setMessage] = useState<string>();
  const submit = async (form: FormData): Promise<void> => {
    setMessage(await props.action(form));
  };
  return (
    <form action={submit}>
      {props.children}
      <button type="submit">{props.label}</button>
      {message === undefined ? null : <p role="alert">{message}</p>}
    </form>
  );
}
