import { usePermDock, useTenant } from "permdock/react";
import { useState } from "react";

import { ActionForm } from "./action-form.tsx";
import { bsb } from "./supabase/client.ts";

/** The token sits in the fragment, which a browser sends to no server. */
const PREFIX = "#join=";

/** Makes a link that lets one person in as a player. */
export function InvitePlayer(props: { readonly worldId: string }) {
  const [link, setLink] = useState<string>();
  const create = async (): Promise<string | undefined> => {
    const result = await bsb.db.$rpc("create_join_link", {
      p_world: props.worldId,
      p_role: "player",
    });
    if (!result.ok) {
      return result.error.message;
    }
    setLink(`${window.location.origin}/${PREFIX}${result.data ?? ""}`);
    return undefined;
  };
  return (
    <>
      <ActionForm action={create} label="Invite a player" />
      {link === undefined ? null : (
        <output aria-label="Join link">{link}</output>
      )}
    </>
  );
}

/** Offers the link the page was opened with. Opening it alone changes nothing. */
export function JoinOnArrival() {
  const permdock = usePermDock();
  const { switchTo } = useTenant();
  const [token, setToken] = useState(() =>
    window.location.hash.startsWith(PREFIX)
      ? window.location.hash.slice(PREFIX.length)
      : undefined,
  );
  if (token === undefined) {
    return null;
  }
  const join = async (): Promise<string | undefined> => {
    window.history.replaceState(null, "", window.location.pathname);
    const result = await bsb.db.$rpc("accept_join_link", { p_token: token });
    if (!result.ok || result.data === null) {
      return "This link does not work.";
    }
    await permdock.refresh();
    await switchTo(result.data);
    setToken(undefined);
    return undefined;
  };
  return <ActionForm action={join} label="Join this world" />;
}
