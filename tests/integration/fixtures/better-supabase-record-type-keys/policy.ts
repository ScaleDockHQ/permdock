import {
  allow,
  definePermissions,
  definePolicy,
  resource,
  role,
} from "permdock";

/**
 * `calendar.read` and `calendar.write` are the calendar block's own keys.
 * `events.edit` answers the `calendar_event` record type's `write`, and
 * `agenda.write` answers the calendar block's `write`; the record type's key is
 * the more specific of the two.
 */
export const permissions = definePermissions({
  calendar: resource({ collection: { read: {}, write: {} } }),
  events: resource({
    collection: { edit: { answers: ["recordTypes.calendar_event.write"] } },
  }),
  agenda: resource({
    collection: { write: { answers: ["blocks.calendar.write"] } },
  }),
});

const { calendar, events, agenda } = permissions;

export const policy = definePolicy(permissions, {
  roles: [
    role("editor", [allow([calendar.read, events.edit])], { on: "tenant" }),
    role("legacy", [allow([calendar.read, calendar.write])], { on: "tenant" }),
    role("planner", [allow([calendar.read, agenda.write])], { on: "tenant" }),
  ],
  scopes: { tenant: { key: "orgId" } },
  subject: () => null,
});
