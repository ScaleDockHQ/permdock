import type { StandardSchemaV1 } from "@standard-schema/spec";

import { ignoreRejection, isThenable } from "./thenable.ts";

/** A method read from the data, called on the object it was read from. */
type Method = (this: object, ...args: unknown[]) => unknown;

/**
 * `value` behind a proxy that reports every read of it, or of an object reached
 * through it, that throws. Each proxy wraps an empty stand-in of the same kind
 * (an array for an array), so the proxy invariants never compare against the
 * real object, and getters and methods run on the real object, so private
 * fields and internal slots keep working.
 */
function watched(
  value: unknown,
  threw: () => void,
  seen: WeakMap<object, unknown>,
): unknown {
  if (typeof value !== "object" || value === null) {
    return value;
  }
  const known = seen.get(value);
  if (known !== undefined) {
    return known;
  }
  const guard = <T>(read: () => T): T => {
    try {
      return read();
    } catch (error) {
      threw();
      throw error;
    }
  };
  const real = value;
  const standIn: object = guard(() => Array.isArray(real)) ? [] : {};
  const proxy = new Proxy(standIn, {
    get: (_target, key): unknown => {
      const read = guard((): unknown => Reflect.get(real, key));
      if (typeof read !== "function") {
        return watched(read, threw, seen);
      }
      // SAFETY: typeof narrowed it to a function; its arguments pass through unread.
      const method = read as Method;
      return (...args: unknown[]): unknown => method.call(real, ...args);
    },
    has: (_target, key): boolean => guard(() => Reflect.has(real, key)),
    ownKeys: (_target): (string | symbol)[] =>
      guard(() => Reflect.ownKeys(real)),
    getOwnPropertyDescriptor: (target, key): PropertyDescriptor | undefined => {
      const found = guard(() => Reflect.getOwnPropertyDescriptor(real, key));
      // A key the stand-in does not hold must be reported configurable.
      return found === undefined ||
        Reflect.getOwnPropertyDescriptor(target, key) !== undefined
        ? found
        : { ...found, configurable: true };
    },
    getPrototypeOf: (_target): object | null =>
      guard(() => Reflect.getPrototypeOf(real)),
  });
  seen.set(real, proxy);
  return proxy;
}

/**
 * Whether a validator that answered `data` with a Promise did so because
 * reading `data` threw, not because the schema is async. Zod, for one, answers
 * a sync parse that throws by retrying on its async path. The schema runs once
 * more on `data` behind a proxy that reports a read that throws: the data is
 * the cause when that run answers synchronously (the schema can be sync for it)
 * or when a read of the data threw.
 */
export function dataThrew(schema: StandardSchemaV1, data: unknown): boolean {
  let threw = false;
  const report = (): void => {
    threw = true;
  };
  try {
    const again = schema["~standard"].validate(
      watched(data, report, new WeakMap()),
    );
    if (!isThenable(again)) {
      return true;
    }
    ignoreRejection(again);
  } catch {
    // A validator that throws is the schema's failure unless a read threw.
  }
  return threw;
}
