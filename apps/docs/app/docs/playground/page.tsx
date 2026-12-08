import type { Metadata } from "next";

import {
  DocsBody,
  DocsDescription,
  DocsPage,
  DocsTitle,
} from "fumadocs-ui/layouts/docs/page";

import { Playground } from "@/components/playground/playground";

const title = "Playground";
const description =
  "Edit roles and grants and see the RLS policies, helpers, grant keys and each persona's access. The access table is PermDock's in-process answer; permdock rls verify checks the same personas against a real database.";

export const metadata: Metadata = { title, description };

export default function Page() {
  return (
    <DocsPage full>
      <DocsTitle>{title}</DocsTitle>
      <DocsDescription>{description}</DocsDescription>
      <DocsBody>
        <Playground />
      </DocsBody>
    </DocsPage>
  );
}
