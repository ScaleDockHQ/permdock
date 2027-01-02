import type { Snapshot } from "permdock";

import {
  focusRefresh,
  PermDockProvider,
  Protected,
  useMemberships,
  usePermDock,
  useTenant,
} from "permdock/react";
import { supabaseRealtimeRefresh } from "permdock/supabase/client";
import { useEffect, useMemo, useState } from "react";

import { ActionForm, field } from "./action-form.tsx";
import { JoinOnArrival } from "./join-links.tsx";
import { Members } from "./members.tsx";
import { permissions } from "./permissions.ts";
import { worldsSnapshot } from "./snapshot.ts";
import { bsb } from "./supabase/client.ts";

const { world } = permissions;

type World = { readonly id: string; readonly name: string };

async function readWorlds(ids: readonly string[]): Promise<readonly World[]> {
  const result = await bsb.db.worlds.list({
    select: ["id", "name"],
    where: { id: { in: [...ids] } },
    orderBy: { created_at: "asc" },
  });
  return result.ok ? result.data : [];
}

function WorldRow(props: {
  readonly world: World;
  readonly active: boolean;
  readonly reload: () => Promise<void>;
}) {
  const { id, name } = props.world;
  const permdock = usePermDock();
  const { switchTo } = useTenant();
  const open = async (): Promise<undefined> => {
    await switchTo(id);
  };
  const rename = async (): Promise<string | undefined> => {
    const result = await bsb.db.worlds.update(id, { name: `${name}!` });
    await props.reload();
    return result.ok ? undefined : result.error.message;
  };
  const remove = async (): Promise<string | undefined> => {
    const result = await bsb.db.worlds.delete(id);
    await permdock.refresh();
    return result.ok ? undefined : result.error.message;
  };
  return (
    <li aria-label={name} aria-current={props.active}>
      <span>{name}</span>
      <ActionForm action={open} label="Open" />
      {/* `tenant` checks this world, whichever one is open. */}
      <Protected permission={world.update} data={{ id }} tenant={id}>
        <ActionForm action={rename} label="Rename" />
      </Protected>
      <Protected permission={world.delete} data={{ id }} tenant={id}>
        <ActionForm action={remove} label="Delete" />
      </Protected>
    </li>
  );
}

/** The user's worlds, read again when the snapshot lists other memberships. */
function useWorlds(): {
  readonly worlds: readonly World[];
  readonly reload: () => Promise<void>;
} {
  const memberships = useMemberships();
  const [worlds, setWorlds] = useState<readonly World[]>([]);
  const ids = useMemo(
    () =>
      memberships.flatMap((item) => (item.id === undefined ? [] : [item.id])),
    [memberships],
  );
  useEffect(() => {
    let current = true;
    const load = async (): Promise<void> => {
      const rows = await readWorlds(ids);
      if (current) {
        setWorlds(rows);
      }
    };
    void load();
    return () => {
      current = false;
    };
  }, [ids]);
  const reload = async (): Promise<void> => {
    setWorlds(await readWorlds(ids));
  };
  return { worlds, reload };
}

function WorldList() {
  const permdock = usePermDock();
  const { tenant, switchTo } = useTenant();
  const { worlds, reload } = useWorlds();
  const create = async (form: FormData): Promise<string | undefined> => {
    const result = await bsb.db.$rpc("create_world", {
      p_name: field(form, "name"),
    });
    if (!result.ok) {
      return result.error.message;
    }
    await permdock.refresh();
    if (result.data !== null) {
      await switchTo(result.data);
    }
    return undefined;
  };
  const open = worlds.find((item) => item.id === tenant);
  return (
    <>
      <ActionForm action={create} label="Create world">
        <label>
          World name <input name="name" maxLength={40} required />
        </label>
      </ActionForm>
      <ul aria-label="Worlds">
        {worlds.map((item) => (
          <WorldRow
            key={item.id}
            world={item}
            active={item.id === tenant}
            reload={reload}
          />
        ))}
      </ul>
      {open === undefined ? (
        <p>Open a world</p>
      ) : (
        <Members key={open.id} worldId={open.id} />
      )}
    </>
  );
}

async function signOut(): Promise<string | undefined> {
  const { error } = await bsb.supabase.auth.signOut();
  return error?.message;
}

/** One source and one trigger per user: a new identity rebuilds the store. */
function connect(userId: string) {
  const source = worldsSnapshot(userId);
  const read = async (): Promise<Snapshot | string> => {
    const snapshot = await source.get();
    return snapshot;
  };
  return {
    snapshotPromise: read(),
    fetchSnapshot: read,
    // The generated trigger on world_members sends to `authz:<uid>` on every change.
    // Focus catches a broadcast sent while Realtime was away.
    refreshOn: [
      supabaseRealtimeRefresh(bsb.supabase, { userId }),
      focusRefresh(),
    ],
  };
}

export default function Worlds(props: { readonly userId: string }) {
  const [connection] = useState(() => connect(props.userId));
  return (
    <PermDockProvider {...connection} endpoint={false}>
      <p>
        These buttons follow a snapshot the browser built, so they only hide
        what would fail. Row security in the database decides every request.
      </p>
      <JoinOnArrival />
      <WorldList />
      <ActionForm action={signOut} label="Sign out" />
    </PermDockProvider>
  );
}
