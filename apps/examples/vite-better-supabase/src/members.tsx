import { Protected } from "permdock/react";
import { useEffect, useState } from "react";

import { ActionForm, field } from "./action-form.tsx";
import { InvitePlayer } from "./join-links.tsx";
import { permissions } from "./permissions.ts";
import { bsb } from "./supabase/client.ts";

type Member = { readonly user_id: string; readonly role: string };

async function readMembers(worldId: string): Promise<readonly Member[]> {
  const result = await bsb.db.world_members.list({
    select: ["user_id", "role"],
    where: { world_id: worldId },
    orderBy: { joined_at: "asc" },
  });
  return result.ok ? result.data : [];
}

/** The members of the open world, with Kick for whoever may. */
export function Members(props: { readonly worldId: string }) {
  const { worldId } = props;
  const [members, setMembers] = useState<readonly Member[]>([]);
  useEffect(() => {
    let current = true;
    const load = async (): Promise<void> => {
      const rows = await readMembers(worldId);
      if (current) {
        setMembers(rows);
      }
    };
    void load();
    return () => {
      current = false;
    };
  }, [worldId]);
  const kick = async (form: FormData): Promise<string | undefined> => {
    const userId = field(form, "user");
    const result = await bsb.db.world_members.delete({
      where: { world_id: worldId, user_id: userId },
    });
    setMembers(await readMembers(worldId));
    return result.ok ? undefined : result.error.message;
  };
  return (
    <section aria-label="Open world">
      <ul aria-label="Members">
        {members.map((member) => (
          <li key={member.user_id}>
            {member.role}
            {member.role === "player" ? (
              <Protected
                permission={permissions.world.kick}
                data={{ id: worldId }}
              >
                <ActionForm action={kick} label="Kick">
                  <input type="hidden" name="user" value={member.user_id} />
                </ActionForm>
              </Protected>
            ) : null}
          </li>
        ))}
      </ul>
      <Protected permission={permissions.world.invite} data={{ id: worldId }}>
        <InvitePlayer worldId={worldId} />
      </Protected>
    </section>
  );
}
